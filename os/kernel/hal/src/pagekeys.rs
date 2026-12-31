// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! KR-16: the keys that seal the pages of the event store HSDE: one set for the machine, one for each tenant, each with an
//! older key while people are taken out of the store. The kernel holds them; HSDE names a page and never gets a key.
//!
//! - **Random,** 32 bytes each, never made from anything. So a key that was overwritten is gone, whatever else is kept.
//! - **Two sealed copies on the disk, always the same.** A change is written to one and then to the other, each read back. It
//!   counts from the moment the first is whole. Every call first finishes what a power cut or a failed write left half done:
//!   [`PageKeys::two`] says that the older key is gone only when it is in neither copy.
//! - **A copy that does not open** is written anew from the other. When neither opens and there was one, every call is an
//!   error: "no key" would make every page look damaged, and new keys would hide that they are lost.
//! - **Numbers go up and are never given twice,** so a page of a tenant that is gone cannot fit a later one.
//!
//! *Limits:* a flash chip may keep an old cell for a while; what lies there is sealed under the device's root. Whoever puts
//! back the whole disk as it was brings the older key back with it.
//!
//! Pure: the caller has the disk, the random numbers and the cipher.

use crate::BlockDev;

pub const TENANTS: usize = 8;
const SETS: usize = 1 + TENANTS;
/// A key and its number.
const KEY: usize = 4 + 32;
const SET: usize = 4 + 2 * KEY;
pub const SAVED: usize = 12 + SETS * SET;
/// Bytes of one copy: what the cipher puts before the table, the table, and room.
pub const COPY: usize = 1024;
pub const HEAD: usize = 128;
const _: () = assert!(HEAD + SAVED <= COPY);
const SECTORS: u64 = COPY as u64 / 512;
const MAGIC: &[u8; 8] = b"HQPKEY1\0";

/// Whose keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Of {
    Machine,
    Tenant(u16),
}
impl Of {
    /// 0 = a free place.
    const fn number(self) -> u32 {
        match self {
            Of::Machine => 1,
            Of::Tenant(t) => 2 + t as u32,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Not read, or not written. Ask again.
    Disk,
    /// There were keys, and no copy of them opens.
    Lost,
    /// All places for tenants are taken, or all numbers.
    Full,
    /// No random numbers, or the cipher refused.
    Random,
    /// [`PageKeys::begin`] while there are two, [`PageKeys::end`] while there is one.
    State,
}

/// Seals a copy where it is: [`SAVED`] bytes behind [`HEAD`]. `gen` is sealed with it.
pub trait Cipher {
    fn seal(&self, copy: &mut [u8; COPY], gen: u64) -> bool;
    /// `None`: it is not one of ours.
    fn open(&self, copy: &mut [u8; COPY]) -> Option<u64>;
    /// Did somebody seal something here? Asked for a copy that does not open.
    fn was(&self, copy: &[u8; COPY]) -> bool;
}

/// Overwritten for good, also when nobody reads it again.
fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        // SAFETY: a byte of a borrowed slice.
        unsafe { core::ptr::write_volatile(x, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[derive(Clone, PartialEq, Eq)]
struct Key {
    /// 0 = none.
    no: u32,
    key: [u8; 32],
}
impl Key {
    const NONE: Key = Key { no: 0, key: [0; 32] };
}
#[derive(Clone, PartialEq, Eq)]
struct Set {
    of: u32,
    newer: Key,
    older: Key,
}
impl Set {
    const FREE: Set = Set { of: 0, newer: Key::NONE, older: Key::NONE };
}
#[derive(Clone, PartialEq, Eq)]
struct Table {
    /// The next key's number.
    next: u32,
    sets: [Set; SETS],
}
impl Drop for Table {
    fn drop(&mut self) {
        for s in &mut self.sets {
            wipe(&mut s.newer.key);
            wipe(&mut s.older.key);
        }
    }
}
impl Table {
    const fn new() -> Table {
        Table { next: 1, sets: [const { Set::FREE }; SETS] }
    }
    fn set(&self, of: Of) -> Option<&Set> {
        self.sets.iter().find(|s| s.of == of.number())
    }
    fn write(&self, out: &mut [u8; SAVED]) {
        out[..8].copy_from_slice(MAGIC);
        out[8..12].copy_from_slice(&self.next.to_le_bytes());
        for (s, b) in self.sets.iter().zip(out[12..].as_chunks_mut::<SET>().0) {
            b[..4].copy_from_slice(&s.of.to_le_bytes());
            for (k, b) in [&s.newer, &s.older].into_iter().zip(b[4..].as_chunks_mut::<KEY>().0) {
                b[..4].copy_from_slice(&k.no.to_le_bytes());
                b[4..].copy_from_slice(&k.key);
            }
        }
    }
    fn read(b: &[u8; SAVED]) -> Option<Table> {
        let mut t = Table::new();
        let n = |b: &[u8]| b.first_chunk().map_or(0, |x| u32::from_le_bytes(*x));
        t.next = n(&b[8..]);
        for (s, b) in t.sets.iter_mut().zip(b[12..].as_chunks::<SET>().0) {
            s.of = n(b);
            for (k, b) in [&mut s.newer, &mut s.older].into_iter().zip(b[4..].as_chunks::<KEY>().0) {
                k.no = n(b);
                k.key.copy_from_slice(&b[4..]);
            }
        }
        (b[..8] == MAGIC[..]).then_some(t)
    }
    /// A new key for this set, which may be a new one. Its old one becomes the older.
    fn begin(&mut self, of: Of, key: &[u8; 32]) -> Result<(), Fault> {
        let no = self.next;
        self.next = no.checked_add(1).ok_or(Fault::Full)?;
        let i = self.sets.iter().position(|s| s.of == of.number());
        // place 0 is the machine's, so that tenants cannot take it
        let free = || if of == Of::Machine { Some(0) } else { (1..SETS).find(|i| self.sets[*i].of == 0) };
        let s = &mut self.sets[i.or_else(free).ok_or(Fault::Full)?];
        s.of = of.number();
        s.older = core::mem::replace(&mut s.newer, Key { no, key: *key });
        Ok(())
    }
}

/// The keys, and where they lie.
pub struct PageKeys {
    table: Table,
    /// First sector of the first copy, and from one copy to the other.
    at: u64,
    apart: u64,
    /// Of the newest copy; it lies in place `gen % 2`.
    gen: u64,
    read: bool,
    /// The other copy does not have what the newest one has.
    half: bool,
    lost: bool,
}

impl PageKeys {
    /// Nothing is read before the first call.
    pub const fn new(at: u64, apart: u64) -> PageKeys {
        PageKeys { table: Table::new(), at, apart, gen: 0, read: false, half: false, lost: false }
    }

    /// The newest key of `of`, made and saved if it has none yet: for a page that is sealed now.
    pub fn newest<D: BlockDev + ?Sized>(&mut self, d: &mut D, c: &impl Cipher, of: Of, random: &mut dyn FnMut(&mut [u8; 32]) -> bool) -> Result<(u32, &[u8; 32]), Fault> {
        self.load(d, c)?;
        if self.table.set(of).is_none() {
            self.fresh(d, c, of, random)?;
        }
        self.table.set(of).map(|s| (s.newer.no, &s.newer.key)).ok_or(Fault::State)
    }
    /// The key with this number, if `of` still has it.
    pub fn numbered<D: BlockDev + ?Sized>(&mut self, d: &mut D, c: &impl Cipher, of: Of, no: u32) -> Result<Option<&[u8; 32]>, Fault> {
        self.load(d, c)?;
        let s = self.table.set(of);
        Ok(s.and_then(|s| [&s.newer, &s.older].into_iter().find(|k| k.no == no && no != 0)).map(|k| &k.key))
    }
    /// Is this the number of the older key? Of what is known without the disk.
    pub fn is_older(&self, of: Of, no: u32) -> bool {
        no != 0 && self.table.set(of).is_some_and(|s| s.older.no == no)
    }
    /// Is the older key still there, on the disk too?
    pub fn two<D: BlockDev + ?Sized>(&mut self, d: &mut D, c: &impl Cipher, of: Of) -> Result<bool, Fault> {
        self.settle(d, c)?;
        Ok(self.table.set(of).is_some_and(|s| s.older.no != 0))
    }
    /// A new key for all that is sealed from now on. A set without any gets its first.
    pub fn begin<D: BlockDev + ?Sized>(&mut self, d: &mut D, c: &impl Cipher, of: Of, random: &mut dyn FnMut(&mut [u8; 32]) -> bool) -> Result<(), Fault> {
        if self.two(d, c, of)? {
            return Err(Fault::State);
        }
        self.fresh(d, c, of, random)
    }
    /// Overwrite the older key.
    pub fn end<D: BlockDev + ?Sized>(&mut self, d: &mut D, c: &impl Cipher, of: Of) -> Result<(), Fault> {
        if !self.two(d, c, of)? {
            return Err(Fault::State);
        }
        self.change(d, c, |t| {
            t.sets.iter_mut().filter(|s| s.of == of.number()).for_each(|s| s.older = Key::NONE);
            Ok(())
        })
    }
    /// Overwrite all keys of a tenant. Nobody reads its pages again. One that has none is no fault.
    pub fn forget<D: BlockDev + ?Sized>(&mut self, d: &mut D, c: &impl Cipher, tenant: u16) -> Result<(), Fault> {
        self.settle(d, c)?;
        let of = Of::Tenant(tenant);
        if self.table.set(of).is_none() {
            return Ok(());
        }
        self.change(d, c, |t| {
            t.sets.iter_mut().filter(|s| s.of == of.number()).for_each(|s| *s = Set::FREE);
            Ok(())
        })
    }

    fn fresh<D: BlockDev + ?Sized>(&mut self, d: &mut D, c: &impl Cipher, of: Of, random: &mut dyn FnMut(&mut [u8; 32]) -> bool) -> Result<(), Fault> {
        let mut key = [0; 32];
        let r = match random(&mut key) && key != [0; 32] {
            true => self.change(d, c, |t| t.begin(of, &key)),
            false => Err(Fault::Random),
        };
        wipe(&mut key);
        r
    }
    fn change<D: BlockDev + ?Sized>(&mut self, d: &mut D, c: &impl Cipher, f: impl FnOnce(&mut Table) -> Result<(), Fault>) -> Result<(), Fault> {
        self.settle(d, c)?;
        let mut t = self.table.clone();
        f(&mut t)?;
        // while it is written that copy may be anything
        self.half = true;
        self.gen = put(d, c, self.at, self.apart, self.gen, &t)?;
        self.table = t;
        self.settle(d, c)
    }
    /// Both copies have the same afterwards, or it is an error.
    fn settle<D: BlockDev + ?Sized>(&mut self, d: &mut D, c: &impl Cipher) -> Result<(), Fault> {
        self.load(d, c)?;
        if self.half {
            self.gen = put(d, c, self.at, self.apart, self.gen, &self.table)?;
            self.half = false;
        }
        Ok(())
    }
    fn load<D: BlockDev + ?Sized>(&mut self, d: &D, c: &impl Cipher) -> Result<(), Fault> {
        if !self.read {
            let mut b = [0; COPY];
            let mut found: [Result<(u64, Table), bool>; 2] = [Err(false), Err(false)];
            for (i, f) in found.iter_mut().enumerate() {
                get(d, self.at + i as u64 * self.apart, &mut b)?;
                let was = c.was(&b);
                *f = c.open(&mut b).filter(|g| *g != 0 && *g % 2 == i as u64)
                    .and_then(|g| Some((g, Table::read(b[HEAD..].first_chunk()?)?))).ok_or(was);
                wipe(&mut b);
            }
            let same = matches!(&found, [Ok(a), Ok(b)] if a.1 == b.1);
            // the first save of all goes to the second place. Cut off, it leaves the first one empty, and no key was in use
            let was = matches!(found[0], Err(true));
            let newest = found.into_iter().flatten().max_by_key(|f| f.0);
            (self.half, self.lost) = (newest.is_some() && !same, newest.is_none() && was);
            if let Some((g, t)) = newest {
                (self.gen, self.table) = (g, t);
            }
            self.read = true;
        }
        if self.lost { Err(Fault::Lost) } else { Ok(()) }
    }
}

fn get<D: BlockDev + ?Sized>(d: &D, at: u64, b: &mut [u8; COPY]) -> Result<(), Fault> {
    b.as_chunks_mut::<512>().0.iter_mut().zip(at..at + SECTORS).try_for_each(|(b, s)| d.read_block(s, b).map_err(|_| Fault::Disk))
}
/// The table into the place that does not have the newest copy, and read back. The new number.
fn put<D: BlockDev + ?Sized>(d: &mut D, c: &impl Cipher, at: u64, apart: u64, gen: u64, t: &Table) -> Result<u64, Fault> {
    let (mut b, mut back, gen) = ([0; COPY], [0; COPY], gen.checked_add(1).ok_or(Fault::Full)?);
    if let Some(s) = b[HEAD..].first_chunk_mut() {
        t.write(s);
    }
    if !c.seal(&mut b, gen) {
        wipe(&mut b);
        return Err(Fault::Random);
    }
    let at = at + gen % 2 * apart;
    b.as_chunks::<512>().0.iter().zip(at..at + SECTORS).try_for_each(|(b, s)| d.write_block(s, b).map_err(|_| Fault::Disk))?;
    get(d, at, &mut back)?;
    if back == b { Ok(gen) } else { Err(Fault::Disk) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BlockErr;
    extern crate std;
    use std::{collections::BTreeSet, vec, vec::Vec};

    const APART: u64 = 4;
    #[derive(Clone)]
    struct Disk {
        b: Vec<[u8; 512]>,
        /// Writes that still arrive.
        left: u32,
        blind: bool,
    }
    impl BlockDev for Disk {
        fn block_count(&self) -> u64 {
            self.b.len() as u64
        }
        fn read_block(&self, at: u64, out: &mut [u8; 512]) -> Result<(), BlockErr> {
            if self.blind {
                return Err(BlockErr::Io);
            }
            *out = self.b[at as usize];
            Ok(())
        }
        fn write_block(&mut self, at: u64, b: &[u8; 512]) -> Result<(), BlockErr> {
            if self.left == 0 {
                return Err(BlockErr::Io);
            }
            self.left -= 1;
            self.b[at as usize] = *b;
            Ok(())
        }
    }
    /// No secret here: a sum in place of a cipher, so that the tests can look for keys on the disk.
    struct Sum;
    fn sum(b: &[u8; COPY]) -> [u8; 32] {
        boot_abi::sha256::digest(&b[32..])
    }
    impl Cipher for Sum {
        fn seal(&self, b: &mut [u8; COPY], gen: u64) -> bool {
            b[32..40].copy_from_slice(&gen.to_le_bytes());
            let s = sum(b);
            b[..32].copy_from_slice(&s);
            true
        }
        fn open(&self, b: &mut [u8; COPY]) -> Option<u64> {
            (b[..32] == sum(b)).then(|| u64::from_le_bytes(*b[32..].first_chunk().unwrap()))
        }
        fn was(&self, b: &[u8; COPY]) -> bool {
            b.iter().any(|x| *x != 0)
        }
    }

    struct T {
        d: Disk,
        k: PageKeys,
        n: u8,
    }
    fn new() -> T {
        T { d: Disk { b: vec![[0; 512]; 6], left: u32::MAX, blind: false }, k: PageKeys::new(0, APART), n: 0 }
    }
    impl T {
        fn restart(&mut self) {
            (self.d.left, self.d.blind, self.k) = (u32::MAX, false, PageKeys::new(0, APART));
        }
        fn newest(&mut self, of: Of) -> Result<(u32, [u8; 32]), Fault> {
            self.k.newest(&mut self.d, &Sum, of, &mut |b| { self.n += 1; b.fill(self.n); true }).map(|(n, k)| (n, *k))
        }
        fn begin(&mut self, of: Of) -> Result<(), Fault> {
            self.k.begin(&mut self.d, &Sum, of, &mut |b| { self.n += 1; b.fill(self.n); true })
        }
        fn end(&mut self, of: Of) -> Result<(), Fault> {
            self.k.end(&mut self.d, &Sum, of)
        }
        fn two(&mut self, of: Of) -> Result<bool, Fault> {
            self.k.two(&mut self.d, &Sum, of)
        }
        fn has(&mut self, of: Of, no: u32) -> bool {
            self.k.numbered(&mut self.d, &Sum, of, no).unwrap().is_some()
        }
        /// Is this key anywhere on the disk?
        fn lies(&self, key: &[u8; 32]) -> bool {
            self.d.b.concat().windows(32).any(|w| w == key)
        }
    }
    const M: Of = Of::Machine;
    const A: Of = Of::Tenant(0);
    const B: Of = Of::Tenant(65535);

    #[test]
    fn a_round() {
        let mut t = new();
        assert_eq!((t.two(M), t.end(M)), (Ok(false), Err(Fault::State)));
        let first: Vec<_> = [M, A, B].map(|o| t.newest(o).unwrap()).to_vec();
        assert_eq!(first.iter().map(|k| k.0).collect::<BTreeSet<_>>().len(), 3);
        t.restart();
        assert_eq!([M, A, B].map(|o| t.newest(o).unwrap()).to_vec(), first);
        assert_eq!((t.begin(A), t.begin(A), t.two(A), t.two(M), t.two(B)), (Ok(()), Err(Fault::State), Ok(true), Ok(false), Ok(false)));
        t.restart();
        let new = t.newest(A).unwrap();
        assert!(new.0 > first[2].0 && t.has(A, first[1].0) && t.k.is_older(A, first[1].0) && !t.k.is_older(A, new.0));
        assert!(!t.has(A, first[0].0) && !t.has(B, new.0) && !t.has(A, 0) && !t.k.is_older(B, 0), "a key is its set's alone");
        assert!(t.lies(&first[1].1));
        assert_eq!((t.end(A), t.end(A), t.two(A)), (Ok(()), Err(Fault::State), Ok(false)));
        assert!(!t.has(A, first[1].0) && !t.lies(&first[1].1) && t.lies(&first[0].1) && t.newest(A) == Ok(new));
        // a set that has nothing yet
        assert_eq!((t.begin(Of::Tenant(3)), t.two(Of::Tenant(3))), (Ok(()), Ok(false)));
        assert_eq!(t.k.forget(&mut t.d, &Sum, 65535), Ok(()));
        assert!(!t.lies(&first[2].1) && !t.has(B, first[2].0) && t.newest(B).unwrap().0 > new.0);
        assert_eq!(t.k.forget(&mut t.d, &Sum, 77), Ok(()));
    }

    /// Eight tenants and no more; the machine has its own place.
    #[test]
    fn full() {
        let mut t = new();
        for i in 0..TENANTS as u16 {
            t.newest(Of::Tenant(i)).unwrap();
        }
        assert_eq!(t.newest(Of::Tenant(8)), Err(Fault::Full));
        assert!(t.newest(M).is_ok());
        assert_eq!(t.k.forget(&mut t.d, &Sum, 2), Ok(()));
        t.restart();
        assert!(t.newest(Of::Tenant(8)).is_ok() && t.newest(Of::Tenant(9)) == Err(Fault::Full) && t.newest(Of::Tenant(7)).is_ok());
    }

    /// Every change, cut off after each write, and then a start: it happened or it did not, and the older key is not said to
    /// be gone while it lies anywhere. The same when only the write failed and nobody started anew.
    #[test]
    fn the_power_goes() {
        for restart in [true, false] {
            for cut in 0..=2 * SECTORS as u32 {
                let mut t = new();
                let old = t.newest(A).unwrap();
                let machine = t.newest(M).unwrap();
                t.d.left = cut;
                let r = t.begin(A);
                assert_eq!(r.is_ok(), cut == 4, "{cut}");
                if restart { t.restart() } else { t.d.left = u32::MAX }
                let began = t.two(A).unwrap();
                assert!(began || r.is_err());
                // after one of two sectors the copy may already be whole, when the second is the same as before
                assert!(if began { cut > 0 } else { cut < 2 }, "{cut}");
                assert_eq!(t.newest(A).unwrap().0 != old.0, began);
                assert!(t.has(A, old.0));
                if !began {
                    t.begin(A).unwrap();
                }
                let new = t.newest(A).unwrap();
                t.restart();
                assert_eq!(t.newest(A), Ok(new));

                t.d.left = cut;
                let r = t.end(A);
                assert_eq!(r.is_ok(), cut == 4);
                if restart { t.restart() } else { t.d.left = u32::MAX }
                if t.two(A).unwrap() {
                    assert!(cut < 2);
                    t.end(A).unwrap();
                }
                assert!(!t.lies(&old.1), "{cut}");
                t.restart();
                assert_eq!((t.newest(A), t.newest(M), t.two(A)), (Ok(new), Ok(machine), Ok(false)));
            }
        }
        // the disk refuses while the second copy still has it: no answer, and never "gone"
        let mut t = new();
        let old = t.newest(A).unwrap();
        t.begin(A).unwrap();
        t.d.left = 2;
        assert_eq!((t.end(A), t.two(A), t.lies(&old.1)), (Err(Fault::Disk), Err(Fault::Disk), true));
        t.d.left = u32::MAX;
        assert_eq!((t.two(A), t.lies(&old.1)), (Ok(false), false));
    }

    /// The very first key, cut off: no page was sealed with it, and there is nothing to lose.
    #[test]
    fn the_first_save() {
        for cut in 0..4 {
            let mut t = new();
            t.d.left = cut;
            assert_eq!(t.newest(M), Err(Fault::Disk));
            t.restart();
            assert!(t.newest(M).is_ok(), "{cut}");
            t.restart();
            assert_eq!((t.newest(M).unwrap().0, t.two(M)), (1, Ok(false)));
        }
    }

    #[test]
    fn damage() {
        let mut t = new();
        let k = t.newest(A).unwrap();
        for copy in [0, APART as usize] {
            t.d.b[copy + 1][300] ^= 1;
            t.d.b[copy][200] ^= 1;
            t.restart();
            assert_eq!((t.newest(A), t.two(A)), (Ok(k), Ok(false)));
        }
        // now both are whole again
        t.restart();
        assert_eq!(t.newest(A), Ok(k));
        t.d.b[0][200] ^= 1;
        t.d.b[APART as usize][200] ^= 1;
        let was = t.d.b.clone();
        t.restart();
        assert_eq!((t.newest(A), t.two(A), t.begin(A), t.k.forget(&mut t.d, &Sum, 0)), (Err(Fault::Lost), Err(Fault::Lost), Err(Fault::Lost), Err(Fault::Lost)));
        assert!(t.d.b == was, "nothing is written over them");
        // the disk does not answer: that is no damage, and it is asked again
        let mut t = new();
        let k = t.newest(A).unwrap();
        t.restart();
        t.d.blind = true;
        assert_eq!((t.newest(A), t.two(A)), (Err(Fault::Disk), Err(Fault::Disk)));
        t.d.blind = false;
        assert_eq!(t.newest(A), Ok(k));
        // no random numbers
        assert_eq!(t.k.begin(&mut t.d, &Sum, A, &mut |_| false), Err(Fault::Random));
        assert_eq!(t.k.begin(&mut t.d, &Sum, A, &mut |_| true), Err(Fault::Random));
        assert_eq!((t.newest(A), t.two(A)), (Ok(k), Ok(false)));
    }
}
