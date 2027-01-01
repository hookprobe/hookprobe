// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The two places for pages: every write may be the last one, and a disk may lose what it was not told to keep, in any order.
extern crate std;
use super::*;
use std::collections::BTreeMap;
use std::vec::Vec;

const AT: u64 = 7;
type Sector = [u8; 512];

/// A disk with a write cache. The power goes after `left` sectors; then what was written since the last flush is in `cache`.
#[derive(Clone, Default)]
struct Disk {
    kept: BTreeMap<u64, Sector>,
    cache: Vec<(u64, Sector)>,
    left: Option<usize>,
    written: usize,
    deaf: bool,
    /// Takes this sector and stores another one.
    lies: Option<u64>,
}
impl Medium for Disk {
    fn read(&self, lba: u64, out: &mut [u8]) -> Result<(), BlockErr> {
        assert!(!out.is_empty() && out.len().is_multiple_of(512) && lba >= AT && lba + out.len() as u64 / 512 <= AT + SECTORS);
        if self.deaf {
            return Err(BlockErr::Io);
        }
        for (k, o) in (lba..).zip(out.chunks_exact_mut(512)) {
            let s = self.cache.iter().rev().find(|(at, _)| *at == k).map(|(_, s)| s).or(self.kept.get(&k));
            o.copy_from_slice(s.unwrap_or(&[0; 512]));
        }
        Ok(())
    }
    fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), BlockErr> {
        assert!(!data.is_empty() && data.len().is_multiple_of(512) && lba >= AT && lba + data.len() as u64 / 512 <= AT + SECTORS);
        for (k, d) in (lba..).zip(data.chunks_exact(512)) {
            if self.left == Some(0) {
                return Err(BlockErr::Io);
            }
            self.left = self.left.map(|n| n - 1);
            let mut s: Sector = d.try_into().unwrap();
            s[300] ^= u8::from(self.lies == Some(k));
            self.cache.push((k, s));
            self.written += 1;
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BlockErr> {
        if self.left == Some(0) {
            return Err(BlockErr::Io);
        }
        self.kept.extend(self.cache.drain(..));
        Ok(())
    }
}
impl Disk {
    /// Every disk that can be found after the power went: any part of the cache came through, and one of those sectors half.
    fn after_the_cut(&self) -> Vec<Disk> {
        let mut all = Vec::new();
        for some in 0..1u32 << self.cache.len() {
            let through: Vec<_> = self.cache.iter().enumerate().filter(|(i, _)| some >> i & 1 == 1).map(|(_, c)| *c).collect();
            for torn in 0..=through.len() {
                let mut kept = self.kept.clone();
                for (i, (at, s)) in through.iter().enumerate() {
                    let mut s = *s;
                    if i == torn {
                        s[200..].copy_from_slice(&kept.get(at).unwrap_or(&[0; 512])[200..]);
                    }
                    kept.insert(*at, s);
                }
                all.push(Disk { kept, ..Disk::default() });
            }
        }
        all
    }
    fn flip(&mut self, lba: u64, byte: usize) {
        self.kept.entry(lba).or_insert([0; 512])[byte] ^= 0x10;
    }
}

const LEN: usize = 2900;
fn pages(version: u64) -> Vec<u8> {
    (0..LEN as u64).map(|i| (i * 7 + i / 251 + version * 13) as u8).collect()
}
fn run(m: &Disk, mut c: Check) -> Result<Checked, Refusal> {
    let mut room = [0; 1024];
    loop {
        if let Some(c) = c.step(m, &mut room)? {
            return Ok(c);
        }
    }
}
fn all(m: &Disk, h: &Held) -> Vec<u8> {
    let (mut got, mut room) = (Vec::new(), [0; 512]);
    loop {
        match h.read(m, got.len() as u64, &mut room).unwrap() {
            [] => return got,
            piece => got.extend_from_slice(piece),
        }
    }
}
fn bring(s: &Store, m: &mut Disk, version: u64) -> Result<Checked, Refusal> {
    let data = pages(version);
    let mut i = s.begin(m, version, LEN as u64)?;
    for piece in data.chunks(700) {
        i.write(m, piece)?;
    }
    let c = i.finish(m)?;
    run(m, c)
}
fn update(s: &mut Store, m: &mut Disk, version: u64) -> Result<(), Refusal> {
    let c = bring(s, m, version)?;
    let c = s.name(m, c)?;
    s.serve(m, c)
}
/// What a start does. The version that is served, whose bytes are all right.
fn start(m: &mut Disk) -> (Store, Option<u64>) {
    let mut s = Store::new(AT);
    while let Some(c) = s.check(&s.table(m).unwrap()) {
        match run(m, c) {
            Ok(c) => {
                s.serve(m, c).unwrap();
                let h = s.hold().unwrap();
                let v = h.package().version;
                assert_eq!(all(m, &h), pages(v));
                s.release(h);
                return (s, Some(v));
            }
            Err(Refusal::Damaged) => drop(s.failed(m).unwrap()),
            Err(e) => panic!("{e:?}"),
        }
    }
    (s, None)
}
fn with(versions: &[u64]) -> (Store, Disk) {
    let (mut s, mut m) = (Store::new(AT), Disk::default());
    versions.iter().for_each(|v| update(&mut s, &mut m, *v).unwrap());
    (s, m)
}

#[test]
fn a_new_package_is_served_and_found_again() {
    let (s, mut m) = with(&[]);
    assert!(s.check(&s.table(&m).unwrap()).is_none() && start(&mut m).1.is_none());
    for n in 1..6u64 {
        let all: Vec<u64> = (1..=n).collect();
        let (_, mut m) = with(&all);
        assert_eq!(start(&mut m).1, Some(n));
    }
}

/// The power goes after every sector, and every mixture of what was not flushed is on the disk afterwards.
#[test]
fn after_a_power_cut_it_is_the_old_or_the_new_one() {
    for before in [&[][..], &[3], &[3, 4], &[3, 4, 5]] {
        let old = before.last().copied();
        let (mut seen_old, mut seen_new) = (false, false);
        // the table, six sectors of pages, the table; with one more nothing is cut
        for left in 0..=9 {
            let (mut s, mut m) = with(before);
            m.left = Some(left);
            let done = update(&mut s, &mut m, 9).is_ok();
            assert_eq!(done, left == 9, "the test knows each write");
            for mut d in m.after_the_cut() {
                let (mut s, found) = start(&mut d);
                assert!(found == Some(9) || (!done && found == old), "{before:?}, {left}: {found:?}");
                seen_new |= found == Some(9);
                seen_old |= found == old;
                // and the next one goes in
                update(&mut s, &mut d, 10).unwrap();
                assert_eq!(start(&mut d).1, Some(10));
            }
        }
        assert!(seen_old && seen_new);
    }
}

/// The same while the table is changed by the two that say how it went.
#[test]
fn a_power_cut_in_worked_or_failed() {
    for left in 0..=2 {
        let (s, mut m) = with(&[3, 4]);
        m.left = Some(left);
        assert_eq!(s.worked(&mut m).is_ok(), left == 2);
        for mut d in m.after_the_cut() {
            assert_eq!(start(&mut d).1, Some(4));
        }
        let (s, mut m) = with(&[3, 4]);
        m.left = Some(left);
        assert_eq!(s.failed(&mut m), if left == 2 { Ok(true) } else { Err(Refusal::Disk) });
        for mut d in m.after_the_cut() {
            let found = start(&mut d).1;
            assert!(found == Some(3) || (left < 2 && found == Some(4)));
        }
    }
}

#[test]
fn one_flipped_bit_never_gets_through() {
    let (s, m) = with(&[3, 4]);
    let half = s.at(s.table(&m).unwrap().runs);
    // the table that counts, and the one before it: then the package before this one, or this one
    for (at, byte) in (0..2).flat_map(|k| (0..512).map(move |b| (AT + k, b))) {
        let mut d = m.clone();
        d.flip(at, byte);
        assert!(matches!(start(&mut d).1, Some(3 | 4)), "table {at}, byte {byte}");
    }
    for byte in 0..LEN.next_multiple_of(512) {
        let mut d = m.clone();
        d.flip(half + byte as u64 / 512, byte % 512);
        // behind the last byte of the package nobody looks, and nothing of it is given out
        assert_eq!(start(&mut d).1, Some(if byte < LEN { 3 } else { 4 }), "byte {byte}");
        // once the new one has worked nothing older comes back
        let mut d = m.clone();
        let (s, _) = start(&mut d);
        s.worked(&mut d).unwrap();
        d.flip(half + byte as u64 / 512, byte % 512);
        assert_eq!(start(&mut d).1, (byte >= LEN).then_some(4), "byte {byte}");
    }
    // both tables gone: nothing is served, and a new package goes in
    let mut d = m.clone();
    (d.flip(AT, 9), d.flip(AT + 1, 9));
    let (mut s, found) = start(&mut d);
    assert!(found.is_none());
    update(&mut s, &mut d, 5).unwrap();
    assert_eq!(start(&mut d).1, Some(5));
}

#[test]
fn nothing_older_after_a_newer_one_worked() {
    let (mut s, mut m) = with(&[5]);
    update(&mut s, &mut m, 4).unwrap(); // nobody has said yet that 5 works
    update(&mut s, &mut m, 6).unwrap();
    s.worked(&mut m).unwrap();
    let before = m.written;
    s.worked(&mut m).unwrap();
    assert_eq!(bring(&s, &mut m, 5).err(), Some(Refusal::Old));
    assert_eq!(m.written, before, "nothing was written");
    update(&mut s, &mut m, 6).unwrap();
    assert_eq!(start(&mut m).1, Some(6));
    // it is the package that is served that worked, not the one that the table names since
    let c = bring(&s, &mut m, 8).unwrap();
    let c = s.name(&mut m, c).unwrap();
    assert_eq!(s.worked(&mut m), Err(Refusal::Changed));
    assert_eq!(s.table(&m).unwrap().floor, 6);
    s.serve(&m, c).unwrap();
    s.worked(&mut m).unwrap();
    assert_eq!(s.table(&m).unwrap().floor, 8);
    assert_eq!(Store::new(AT).worked(&mut m), Err(Refusal::Nothing));
}

#[test]
fn a_newer_one_works_while_an_older_one_is_on_its_way() {
    let (mut s, mut m) = with(&[3]);
    s.worked(&mut m).unwrap();
    update(&mut s, &mut m, 5).unwrap();
    for version in [4, 5] {
        let c = bring(&s, &mut m, version).unwrap();
        s.worked(&mut m).unwrap(); // the floor is 5 from the first round on
        assert_eq!(s.name(&mut m, c).err(), (version == 4).then_some(Refusal::Old));
        assert_eq!(start(&mut m).1, Some(5));
    }
}

/// A disk that does not read for a moment takes nothing away, also when there is nothing to fall back to.
#[test]
fn a_read_error_does_not_end_a_package() {
    let (s, mut m) = with(&[3, 4]);
    s.worked(&mut m).unwrap();
    let (before, table) = (m.written, s.table(&m).unwrap());
    let (mut c, mut room) = (s.check(&table).unwrap(), [0; 512]);
    assert_eq!(c.step(&m, &mut room), Ok(None));
    m.deaf = true;
    assert_eq!(c.step(&m, &mut room), Err(Refusal::Disk));
    m.deaf = false;
    // the same check goes on where it was, and so does a new start
    assert_eq!(run(&m, c).unwrap().package().version, 4);
    assert_eq!((start(&mut m).1, m.written), (Some(4), before));
}

#[test]
fn only_as_long_as_was_said() {
    let (s, mut m) = with(&[3]);
    let before = m.written;
    for len in [0, MOST + 1, u64::MAX] {
        assert_eq!(s.begin(&mut m, 4, len).err(), Some(Refusal::Size));
    }
    assert_eq!(m.written, before, "nothing was written");
    // one byte more than said, in one piece or as the last of many
    let mut i = s.begin(&mut m, 4, 1000).unwrap();
    assert_eq!(i.write(&mut m, &[1; 1001]), Err(Refusal::Size));
    assert_eq!(i.finish(&mut m).err(), Some(Refusal::Disk));
    let mut i = s.begin(&mut m, 4, 1000).unwrap();
    i.write(&mut m, &[1; 1000]).unwrap();
    assert_eq!(i.write(&mut m, &[1]), Err(Refusal::Size));
    // one byte fewer
    let mut i = s.begin(&mut m, 4, 1000).unwrap();
    i.write(&mut m, &[1; 999]).unwrap();
    assert_eq!(i.finish(&mut m).err(), Some(Refusal::Size));
    assert_eq!(start(&mut m).1, Some(3));
}

/// The largest one there is, into the second half: the disk of the test takes nothing outside its range.
#[test]
fn the_largest_package_fits() {
    let (mut s, mut m) = with(&[3]);
    let piece: Vec<u8> = (0..1 << 20).map(|i: u32| (i * 31 >> 7) as u8).collect();
    let mut i = s.begin(&mut m, 4, MOST).unwrap();
    for _ in 0..MOST >> 20 {
        i.write(&mut m, &piece).unwrap();
    }
    let mut c = i.finish(&mut m).unwrap();
    let mut room = std::vec![0; 1 << 20];
    let c = loop {
        if let Some(c) = c.step(&m, &mut room).unwrap() {
            break c;
        }
    };
    let c = s.name(&mut m, c).unwrap();
    s.serve(&m, c).unwrap();
    let h = s.hold().unwrap();
    assert_eq!(h.read(&m, MOST - 5, &mut room).unwrap(), &piece[piece.len() - 5..]);
    assert!(h.read(&m, MOST, &mut room).unwrap().is_empty() && h.read(&m, u64::MAX, &mut room).unwrap().is_empty());
    s.release(h);
}

#[test]
fn a_request_keeps_its_package_while_a_new_one_comes() {
    let (mut s, mut m) = with(&[3]);
    let (one, two) = (s.hold().unwrap(), s.hold().unwrap());
    let c = bring(&s, &mut m, 4).unwrap();
    // the half that is served is closed for writing between the two steps too
    let c = s.name(&mut m, c).unwrap();
    assert_eq!(s.begin(&mut m, 5, 9).err(), Some(Refusal::Busy));
    s.serve(&m, c).unwrap();
    let new = s.hold().unwrap();
    assert_eq!((all(&m, &one), all(&m, &new)), (pages(3), pages(4)));
    assert_eq!(s.begin(&mut m, 5, 9).err(), Some(Refusal::Busy));
    s.release(one);
    assert_eq!(s.begin(&mut m, 5, 9).err(), Some(Refusal::Busy), "one of them still reads");
    assert_eq!(all(&m, &two), pages(3));
    s.release(two);
    update(&mut s, &mut m, 5).unwrap();
    assert_eq!(all(&m, &new), pages(4));
    s.release(new);
    s.stop();
    assert!(s.hold().is_none());
}

/// Nothing counts in the table, but a request still reads: its half stays as it is.
#[test]
fn a_failed_package_stays_while_it_is_read() {
    let (mut s, mut m) = with(&[3]);
    let h = s.hold().unwrap();
    assert_eq!(s.failed(&mut m), Ok(false));
    assert_eq!(s.failed(&mut m), Err(Refusal::Nothing));
    s.stop();
    update(&mut s, &mut m, 4).unwrap();
    assert_eq!(all(&m, &h), pages(3));
    s.release(h);
    update(&mut s, &mut m, 5).unwrap();
    assert_eq!(start(&mut m).1, Some(5));
}

#[test]
fn only_what_the_table_names_is_served() {
    let (mut s, mut m) = with(&[3]);
    // not named yet
    let c = bring(&s, &mut m, 4).unwrap();
    assert_eq!(s.serve(&m, c), Err(Refusal::Changed));
    // another one was begun since
    let c = bring(&s, &mut m, 5).unwrap();
    let _ = s.begin(&mut m, 6, 9).unwrap();
    assert_eq!(s.name(&mut m, c).err(), Some(Refusal::Changed));
    // checked at the start, and written over before it was served
    let mut late = Store::new(AT);
    let old = run(&m, late.check(&late.table(&m).unwrap()).unwrap()).unwrap();
    for v in [7, 8] {
        let c = bring(&late, &mut m, v).unwrap();
        drop(late.name(&mut m, c).unwrap());
    }
    assert_eq!(late.serve(&m, old), Err(Refusal::Changed));
    assert_eq!(start(&mut m).1, Some(8));
}

#[test]
fn a_disk_that_does_not_read_or_stores_something_else() {
    let (s, mut m) = with(&[3]);
    let before = m.written;
    m.deaf = true;
    assert_eq!(bring(&s, &mut m, 4).err(), Some(Refusal::Disk));
    assert_eq!((s.worked(&mut m), s.failed(&mut m)), (Err(Refusal::Disk), Err(Refusal::Disk)));
    assert_eq!(m.written, before, "no new table over one that cannot be read");
    m.deaf = false;
    for lba in [AT, AT + 1, AT + HEAD + HALF, AT + HEAD + HALF + 5] {
        let (mut s, mut m) = with(&[3]);
        m.lies = Some(lba);
        assert_eq!(update(&mut s, &mut m, 4), Err(Refusal::Damaged), "{lba}");
        m.lies = None;
        assert_eq!(start(&mut m).1, Some(3));
    }
}

#[test]
fn pieces_of_any_length() {
    let data = pages(1);
    for size in [1, 7, 511, 512, 513, 1024, 1500, LEN] {
        let (mut s, mut m) = with(&[3]);
        let mut i = s.begin(&mut m, 4, LEN as u64).unwrap();
        for piece in data.chunks(size) {
            i.write(&mut m, piece).unwrap();
            i.write(&mut m, &[]).unwrap();
        }
        let c = i.finish(&mut m).unwrap();
        let c = run(&m, c).unwrap();
        assert_eq!(c.package().hash, sha256::digest(&data));
        let mut room = [0; 1500]; // two sectors of it are used
        for from in 0..=LEN {
            let got = c.read(&m, from as u64, &mut room).unwrap();
            assert_eq!(got, &data[from..from + got.len()]);
            assert_eq!(got.len(), (LEN - from).min(1024 - from % 512));
        }
        assert_eq!(c.read(&m, 0, &mut [0; 511]), Err(Refusal::Size));
        let c = s.name(&mut m, c).unwrap();
        s.serve(&m, c).unwrap();
    }
}
