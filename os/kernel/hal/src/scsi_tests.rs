// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
extern crate std;
use super::*;
use crate::gpt::tests::disk as table;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::vec;
use std::vec::Vec;

const DATA: [u8; 16] = [7; 16];

/// A controller with one disk: a write cache in front of the medium, a place in the row of units, and answers to throw in.
struct State {
    medium: Vec<u8>,
    cache: Vec<u8>,
    unit: Unit,
    luns: Vec<[u8; 8]>,
    kind: u8,
    block: u32,
    /// Answers given instead of the next commands: (response, status, sense), and whether the cache is lost with it.
    faults: VecDeque<([u8; RESP], bool)>,
    log: Vec<Vec<u8>>,
    asked: Vec<u16>,
    /// Bytes of units that the list claims, and bytes left over; and the last sector in the short form.
    list: Option<(u32, u32)>,
    last: Option<u32>,
    pauses: u32,
    gone: bool,
    only_short: bool,
    /// What it says of its write cache: nothing, or on or off; in the long form only; and the bytes before the page.
    wce: Option<bool>,
    only_ten: bool,
    blocks: usize,
    /// The answer to "empty the cache".
    sync: Option<[u8; RESP]>,
    /// Overrides the bytes left over.
    left: Option<u32>,
}
#[derive(Clone)]
struct Fake(Rc<RefCell<State>>);

fn answer(response: u8, status: u8, sense: &[u8]) -> [u8; RESP] {
    let mut r = [0; RESP];
    r[..4].copy_from_slice(&(sense.len() as u32).to_le_bytes());
    (r[10], r[11]) = (status, response);
    r[12..12 + sense.len()].copy_from_slice(sense);
    r
}
fn told(key: u8, asc: u8, ascq: u8) -> [u8; RESP] {
    let mut s = [0; 18];
    (s[0], s[2], s[12], s[13]) = (0x70, key, asc, ascq);
    answer(0, 2, &s)
}

impl Bus for Fake {
    fn run(&self, q: &[u8; REQ], data: Data<'_>) -> Option<[u8; RESP]> {
        let s = &mut *self.0.borrow_mut();
        if s.gone {
            return None;
        }
        s.log.push(q[19..].to_vec());
        s.asked.push(u16::from_be_bytes([q[2] & 0x3f, q[3]]));
        if let Some((a, wipe)) = s.faults.pop_front() {
            if wipe {
                s.cache = s.medium.clone();
            }
            return Some(a);
        }
        assert_eq!((q[0], &q[4..8], &q[16..19]), (1, &[0; 4][..], &[0; 3][..]));
        let lun = u16::from_be_bytes([q[2] & 0x3f, q[3]]);
        if q[1] != s.unit.target {
            return Some(answer(3, 0, &[]));
        }
        let c = &q[19..];
        let here = lun == s.unit.lun;
        let be = |a: usize, n: usize| c[a..a + n].iter().fold(0u64, |v, b| v << 8 | u64::from(*b));
        let last = s.medium.len() as u64 / 512 - 1;
        let mut out = vec![];
        match c[0] {
            0xa0 => {
                out.extend(s.list.map_or(s.luns.len() as u32 * 8, |l| l.0).to_be_bytes());
                out.extend([0; 4]);
                s.luns.iter().for_each(|l| out.extend(l));
            }
            0x12 => out = { let mut b = vec![0; 36]; b[0] = if here { s.kind } else { 0x7f }; b },
            _ if !here => return Some(told(5, 0x25, 0)),
            0x9e if !s.only_short => {
                out.extend(last.to_be_bytes());
                out.extend(s.block.to_be_bytes());
                out.extend([0; 20]);
            }
            0x25 => {
                out.extend(s.last.unwrap_or(last as u32).to_be_bytes());
                out.extend(s.block.to_be_bytes());
            }
            0x28 | 0x88 | 0x2a | 0x8a => {
                let (l, n) = if c[0] < 0x80 { (be(2, 4), be(7, 2)) } else { (be(2, 8), be(10, 4)) };
                let r = l as usize * 512..(l + n) as usize * 512;
                assert_eq!(matches!(data, Data::Out(_)), c[0] & 2 != 0, "reads read and writes write");
                match data {
                    Data::In(b) => b.copy_from_slice(&s.cache[r]),
                    Data::Out(b) => {
                        s.cache[r.clone()].copy_from_slice(b);
                        if s.wce == Some(false) {
                            s.medium[r].copy_from_slice(b);
                        }
                    }
                    Data::None => panic!(),
                }
                let mut a = answer(0, 0, &[]);
                a[4..8].copy_from_slice(&s.left.unwrap_or(0).to_le_bytes());
                return Some(a);
            }
            0x1a | 0x5a if s.wce.is_some() && (c[0] == 0x5a || !s.only_ten) => {
                assert_eq!((c[1], c[2]), (8, 8), "no descriptors, the caching page");
                let mut page = vec![0x88, 18, if s.wce == Some(true) { 4 } else { 0xfb }];
                page.resize(20, 0);
                let n = s.blocks + page.len();
                out = if c[0] == 0x1a { vec![n as u8 + 3, 0, 0, s.blocks as u8] } else { vec![0, n as u8 + 6, 0, 0, 0, 0, 0, s.blocks as u8] };
                out.extend(vec![0x55; s.blocks]);
                out.extend(page);
            }
            0x35 if s.sync.is_some() => return s.sync,
            0x35 => {
                s.medium = s.cache.clone();
                return Some(answer(0, 0, &[]));
            }
            _ => return Some(told(5, 0x20, 0)),
        }
        let Data::In(b) = data else { panic!() };
        let n = out.len().min(b.len());
        b[..n].copy_from_slice(&out[..n]);
        let mut a = answer(0, 0, &[]);
        let left = s.list.filter(|_| c[0] == 0xa0).map_or((b.len() - n) as u32, |l| l.1);
        a[4..8].copy_from_slice(&left.to_le_bytes());
        Some(a)
    }
    fn pause(&self, ms: u32) {
        self.0.borrow_mut().pauses += ms;
    }
}

fn fake(target: u8, lun: u16) -> Fake {
    let mut medium = table(1000, &[(gpt::ESP, 40, 99), (DATA, 100, 899)]);
    for (i, b) in medium.iter_mut().enumerate().skip(40 * 512) {
        *b = (i / 512) as u8 ^ i as u8;
    }
    let l = lun.to_be_bytes();
    let luns = vec![[0, 0, 0, 0, 0, 0, 0, 0], [if lun > 255 { 0x40 | l[0] } else { 0 }, l[1], 0, 0, 0, 0, 0, 0]];
    let luns = if lun == 0 { luns[..1].to_vec() } else { luns };
    Fake(Rc::new(RefCell::new(State { cache: medium.clone(), medium, unit: Unit { target, lun }, luns, kind: 0, block: 512, faults: VecDeque::new(), log: vec![], asked: vec![], list: None, last: None, pauses: 0, gone: false, only_short: false, wce: Some(true), only_ten: false, blocks: 0, sync: None, left: None })))
}
fn open(f: &Fake) -> Result<Disk<Fake>, &'static str> {
    Disk::find(f.clone(), 255, 4096, |_| true)
}
fn ready() -> (Fake, Disk<Fake>) {
    let f = fake(0, 1);
    let mut d = open(&f).unwrap();
    let p = gpt::find(&d, &DATA).unwrap().unwrap();
    assert!(d.open_writes(&p));
    f.0.borrow_mut().log.clear();
    (f, d)
}

#[test]
fn requests_byte_by_byte() {
    let r = request(Unit { target: 3, lun: 0x1234 }, 0x0102, &[0x28, 9]);
    assert_eq!((&r[..8], &r[8..16], &r[16..22]), (&[1, 3, 0x52, 0x34, 0, 0, 0, 0][..], &[2, 1, 0, 0, 0, 0, 0, 0][..], &[0, 0, 0, 0x28, 9, 0][..]));
    assert_eq!(request(Unit { target: 0, lun: 1 }, 1, &[0; 32])[2..4], [0x40, 1]);
}

#[test]
fn the_disk_is_found_wherever_it_is() {
    for (t, l) in [(0, 0), (0, 1), (5, 2), (255, 0), (0, 300)] {
        let f = fake(t, l);
        let d = open(&f).unwrap();
        assert_eq!((d.unit(), d.block_count()), (Unit { target: t, lun: l }, 1000));
        assert_eq!(gpt::find(&d, &gpt::ESP).unwrap().unwrap().first(), 40);
        f.0.borrow_mut().only_short = true;
        assert_eq!(open(&f).unwrap().block_count(), 1000);
    }
    assert!(Disk::find(fake(5, 0), 4, 4096, |_| true).is_err());
    assert_eq!(Disk::find(fake(0, 0), 0, 4096, |_| false).err(), Some("disks, but none is the one"));
    assert!(Disk::find(fake(0, 0), 0, 511, |_| true).is_err());
}

#[test]
fn what_is_not_a_usable_disk_is_left_out() {
    for kind in [5, 0x0c, 0x20, 0x60, 0x7f] {
        let f = fake(0, 0);
        f.0.borrow_mut().kind = kind;
        assert!(open(&f).is_err(), "kind {kind}");
    }
    let f = fake(0, 0);
    f.0.borrow_mut().block = 4096;
    assert!(open(&f).is_err());
    let f = fake(0, 0);
    f.0.borrow_mut().gone = true;
    assert_eq!(open(&f).err(), Some("the controller does not answer"));
}

#[test]
fn a_list_of_units_that_lies() {
    // more than fits, more than was sent, unknown forms, a second level
    let f = fake(0, 1);
    f.0.borrow_mut().luns = (0..200).map(|i| [0, i as u8, 0, 0, 0, 0, 0, 0]).collect();
    assert_eq!(open(&f).unwrap().unit().lun, 1);
    f.0.borrow_mut().luns = vec![[0x80, 1, 0, 0, 0, 0, 0, 0], [0xc1, 1, 0, 0, 0, 0, 0, 0], [1, 1, 0, 0, 0, 0, 0, 0], [0, 1, 1, 0, 0, 0, 0, 0]];
    assert!(open(&f).is_err());
    f.0.borrow_mut().luns.clear();
    assert!(open(&f).is_err());
    // the units are asked in rising order, each once, whatever the list's two lengths say
    let row = |claims: u32, left: u32| {
        let f = fake(0, 9);
        f.0.borrow_mut().luns = [2, 1, 7].map(|i| [0, i, 0, 0, 0, 0, 0, 0]).to_vec();
        f.0.borrow_mut().list = Some((claims, left));
        assert!(Disk::find(f.clone(), 0, 512, |_| true).is_err());
        let asked = f.0.borrow().asked.clone();
        asked
    };
    assert_eq!(row(24, 264 - 32), [0, 1, 2, 7]);
    assert_eq!(row(24, 0), [0, 1, 2, 7], "the rest of the field is not a list");
    assert_eq!(row(4000, 264 - 32), [0, 1, 2, 7], "nor is what was not sent");
    assert_eq!(row(4000, 264 - 24), [0, 1, 2]);
    // nobody at a target: one question, not two
    let f = fake(5, 0);
    assert!(open(&f).is_ok());
    assert_eq!(f.0.borrow().log.len(), 5 + 3);
    // answers without the bytes: no list, then no disk
    let mut none = answer(0, 0, &[]);
    none[4..8].copy_from_slice(&264u32.to_le_bytes());
    let f = fake(0, 0);
    f.0.borrow_mut().faults.push_back((none, false));
    assert!(open(&f).is_ok());
    f.0.borrow_mut().faults.extend([(none, false), (none, false)]);
    assert!(open(&f).is_err());
    // the short form cannot say how large it is
    let f = fake(0, 0);
    (f.0.borrow_mut().only_short, f.0.borrow_mut().last) = (true, Some(u32::MAX));
    assert!(open(&f).is_err());
    // it cannot list: unit 0 is tried
    let f = fake(0, 0);
    f.0.borrow_mut().faults.push_back((told(5, 0x20, 0), false));
    assert!(open(&f).is_ok());
}

#[test]
fn reading_in_pieces_and_never_past_the_end() {
    let (f, d) = ready();
    let mut b = vec![0u8; 20 * 512];
    d.read_blocks(90, &mut b).unwrap();
    assert_eq!(b, f.0.borrow().medium[90 * 512..110 * 512]);
    let sizes: Vec<_> = f.0.borrow().log.iter().map(|c| (c[0], c[5], c[8])).collect();
    assert_eq!(sizes, [(0x28, 90, 8), (0x28, 98, 8), (0x28, 106, 4)]);
    for (l, n) in [(1000, 512), (999, 1024), (u64::MAX, 512), (0, 0), (0, 511), (0, 513)] {
        assert_eq!(d.read_blocks(l, &mut b[..n]), Err(BlockErr::OutOfRange));
    }
    assert!(d.read_blocks(999, &mut b[..512]).is_ok());
    f.0.borrow_mut().left = Some(1);
    assert_eq!(d.read_blocks(90, &mut b), Err(BlockErr::Io), "a part is not the whole");
}

#[test]
fn the_long_form_beyond_two_terabytes() {
    let (f, mut d) = ready();
    d.sectors = 1 << 40;
    f.0.borrow_mut().faults.extend([(told(3, 0, 0), false), (told(3, 0, 0), false)]);
    let mut b = [0; 512];
    assert!(d.read_block(0xffff_ffff, &mut b).is_err() && d.read_block(0x1_0000_0000, &mut b).is_err());
    let s = f.0.borrow();
    assert_eq!(s.log[0][..10], [0x28, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 1, 0]);
    assert_eq!(s.log[1][..16], [0x88, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0]);
}

#[test]
fn writes_go_only_into_the_open_partition() {
    let f = fake(0, 0);
    let mut d = open(&f).unwrap();
    let n = f.0.borrow().log.len();
    assert_eq!(d.write_block(200, &[1; 512]), Err(BlockErr::WriteRefused), "closed at first");
    assert_eq!(f.0.borrow().log.len(), n, "nothing was sent");
    let (boot, data) = (gpt::find(&d, &gpt::ESP).unwrap().unwrap(), gpt::find(&d, &DATA).unwrap().unwrap());
    assert!(d.open_writes(&data) && !d.open_writes(&boot));
    assert_eq!(d.write_block(200, &[1; 512]), Err(BlockErr::WriteRefused), "a refused partition closes the one before");
    assert!(d.open_writes(&data));
    let before = f.0.borrow().cache.clone();
    for (l, n) in [(0, 1), (1, 1), (99, 1), (99, 2), (899, 2), (900, 1), (100, 801)] {
        assert_eq!(d.write(l, &vec![1; n * 512]), Err(BlockErr::WriteRefused), "{l}+{n}");
    }
    assert_eq!(d.write(100, &[1; 100]), Err(BlockErr::OutOfRange));
    assert_eq!(d.write(100, &[1; 700]), Err(BlockErr::OutOfRange));
    let other = gpt::find(&gpt::tests::Mem(table(2000, &[(DATA, 900, 1000)])), &DATA).unwrap().unwrap();
    assert!(!d.open_writes(&other), "a partition of another disk");
    assert!(d.open_writes(&data));
    assert_eq!(f.0.borrow().cache, before);
    assert!(d.write(100, &vec![1; 800 * 512]).is_ok() && d.flush().is_ok());
    let s = f.0.borrow();
    assert!(s.medium[100 * 512..900 * 512].iter().all(|b| *b == 1));
    assert_eq!((&s.medium[..100 * 512], &s.medium[900 * 512..]), (&before[..100 * 512], &before[900 * 512..]));
}

#[test]
fn a_flush_says_yes_only_for_what_the_disk_still_has() {
    // the disk forgets its cache between write and flush, told by a sense code or by the controller
    for reset in [told(6, 0x29, 0), told(6, 0x29, 2), answer(4, 0, &[])] {
        let (f, mut d) = ready();
        d.write(100, &[1; 512]).unwrap();
        f.0.borrow_mut().faults.push_back((reset, true));
        assert!(d.flush().is_err());
        assert!(d.flush().is_err(), "asking again does not make it true");
        d.write(100, &[1; 512]).unwrap();
        assert!(d.flush().is_ok());
        assert_eq!(f.0.borrow().medium[51200], 1);
        // also when a read in between was the one to hear of it
        d.write(101, &[2; 512]).unwrap();
        f.0.borrow_mut().faults.push_back((reset, true));
        d.read_block(5, &mut [0; 512]).unwrap();
        d.write(102, &[2; 512]).unwrap();
        assert!(d.flush().is_err(), "a later write does not hide it");
        // and without anything written it means nothing
        d.write(103, &[2; 512]).unwrap();
        d.flush().unwrap();
        f.0.borrow_mut().faults.push_back((reset, true));
        assert!(d.flush().is_ok());
    }
    // an earlier write failed after its yes; the read that hears of it fails, and the flush too
    for code in [0x71, 0x73, 0xf1] {
        let (f, mut d) = ready();
        d.write(100, &[1; 512]).unwrap();
        f.0.borrow_mut().faults.push_back((answer(0, 2, &[code, 0, 3, 0]), true));
        assert!(d.read_block(5, &mut [0; 512]).is_err());
        assert!(d.flush().is_err());
    }
    // the flush itself fails
    for a in [told(3, 0xc, 0), told(5, 0x20, 0), answer(9, 0, &[])] {
        let (f, mut d) = ready();
        d.write(100, &[1; 512]).unwrap();
        f.0.borrow_mut().sync = Some(a);
        assert!(d.flush().is_err());
        assert!(d.flush().is_err());
    }
}

/// Oracle's disk: no write cache, and it refuses the command that empties one.
#[test]
fn a_disk_without_a_write_cache_is_not_told_to_empty_it() {
    let refusal = Some(told(5, 0x20, 0));
    for (only_ten, blocks) in [(false, 0), (false, 8), (true, 0), (true, 8)] {
        let (f, mut d) = ready();
        (f.0.borrow_mut().only_ten, f.0.borrow_mut().blocks, f.0.borrow_mut().sync) = (only_ten, blocks, refusal);
        assert_eq!(d.write_cache(), Some(true));
        d.write(100, &[1; 512]).unwrap();
        assert!(d.flush().is_err(), "a cache that cannot be emptied");
        assert_eq!(d.refused(), Some(Refused { command: 0x35, response: 0, status: 2, sense: (5, 0x20, 0) }));
        f.0.borrow_mut().wce = Some(false);
        assert_eq!(d.write_cache(), Some(false));
        assert!(d.flush().is_err(), "the write before is not made good by the new answer");
        d.write(100, &[2; 512]).unwrap();
        f.0.borrow_mut().log.clear();
        assert!(d.flush().is_ok());
        assert!(f.0.borrow().log.iter().all(|c| c[0] != 0x35));
        assert_eq!(f.0.borrow().medium[51200], 2);
        // a reset is still heard of, and an earlier write that failed
        for a in [told(6, 0x29, 0), answer(4, 0, &[]), answer(0, 2, &[0x71, 0, 3, 0])] {
            d.write(100, &[2; 512]).unwrap();
            f.0.borrow_mut().faults.push_back((a, false));
            assert!(d.flush().is_err());
        }
        d.write(100, &[2; 512]).unwrap();
        assert!(d.flush().is_ok());
        // it does not say, or not clearly: then it has a cache
        f.0.borrow_mut().wce = None;
        assert_eq!(d.write_cache(), None);
        d.write(100, &[2; 512]).unwrap();
        assert!(d.flush().is_err());
        f.0.borrow_mut().sync = None;
        d.write(100, &[2; 512]).unwrap();
        assert!(d.flush().is_ok());
    }
}

/// Each answer in which something is wrong says nothing, whatever stands in the place of the cache bit.
#[test]
fn a_caching_page_that_is_not_one() {
    struct Page(Vec<u8>, u32);
    impl Bus for Page {
        fn run(&self, q: &[u8; REQ], data: Data<'_>) -> Option<[u8; RESP]> {
            assert_eq!(q[19], 0x1a, "only a refusal leads to the long form");
            let Data::In(b) = data else { panic!() };
            b[..self.0.len()].copy_from_slice(&self.0);
            let mut a = answer(0, 0, &[]);
            a[4..8].copy_from_slice(&self.1.to_le_bytes());
            Some(a)
        }
        fn pause(&self, _: u32) {}
    }
    let ask = |b: &[u8], left| Disk { bus: Page(b.to_vec(), left), unit: Unit { target: 0, lun: 0 }, sectors: 9, step: 512, id: Cell::new(0), window: None, dirty: Cell::new(false), lost: Cell::new(false), refused: Cell::new(None) }.write_cache();
    let good = [23, 0, 0, 0, 8, 18, 0, 0];
    assert_eq!((ask(&good, 12), ask(&good, 29), ask(&good, 30)), (Some(false), Some(false), None), "the bytes that came");
    assert_eq!((ask(&[6, 0, 0, 0, 8, 18, 4], 0), ask(&[5, 0, 0, 0, 8, 18, 4], 0)), (Some(true), None), "the bytes it speaks of");
    for bad in [[23, 0, 0, 0, 10, 18, 0, 0], [23, 0, 0, 0, 0x48, 18, 0, 0], [23, 0, 0, 0, 8, 0, 0, 0], [23, 0, 0, 1, 8, 18, 0, 0], [23, 0, 0, 255, 8, 18, 0, 0], [0; 8], [255; 8]] {
        assert_eq!(ask(&bad, 0), None, "{bad:?}");
    }
}

#[test]
fn answers_that_ask_to_try_again() {
    let mut desc = [0u8; 8];
    (desc[0], desc[1], desc[2]) = (0x72, 6, 0x2a);
    for a in [told(6, 0x2a, 9), told(2, 4, 1), told(0xb, 0, 0), answer(0, 8, &[]), answer(0, 0x28, &[]), answer(5, 0, &[]), answer(0, 2, &desc)] {
        let (f, d) = ready();
        f.0.borrow_mut().faults.extend([(a, false); 3]);
        assert!(d.read_block(100, &mut [0; 512]).is_ok());
        assert_eq!((f.0.borrow().log.len(), f.0.borrow().pauses), (4, 20));
        f.0.borrow_mut().faults.extend(vec![(a, false); 600]);
        assert!(d.read_block(100, &mut [0; 512]).is_err(), "not for ever");
        assert_eq!(f.0.borrow().log.len(), 4 + TRIES as usize);
    }
    for a in [told(3, 0x11, 0), told(4, 0, 0), told(2, 4, 2), told(2, 0x3a, 0), told(2, 0x3a, 1), answer(1, 0, &[]), answer(3, 0, &[]), answer(6, 0, &[]), answer(9, 0, &[]), answer(77, 0, &[]), answer(0, 0x18, &[]), answer(0, 2, &[]), answer(0, 2, &[0x55; 90])] {
        let (f, d) = ready();
        f.0.borrow_mut().faults.push_back((a, false));
        assert_eq!(d.read_block(100, &mut [0; 512]), Err(BlockErr::Io));
        assert_eq!(f.0.borrow().log.len(), 1, "and no second time");
    }
    let (f, d) = ready();
    f.0.borrow_mut().faults.push_back((told(1, 0x17, 0), false));
    assert!(d.read_block(100, &mut [0; 512]).is_ok(), "read with a repair");
    let (f, mut d) = ready();
    f.0.borrow_mut().faults.push_back((told(7, 0x27, 0), false));
    assert_eq!(d.write(100, &[0; 512]), Err(BlockErr::WriteRefused));
}

#[test]
fn a_sense_length_that_lies() {
    let mut r = told(6, 0x29, 0);
    r[..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(judge(&r), Said::AgainAfterReset);
    r[..4].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(judge(&r), Said::Failed, "what the device did not say it wrote is not read");
}

/// Any answers in any order: no panic, no endless loop, and never a byte outside the partition.
#[test]
fn any_answer_at_all() {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut r = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let (f, mut d) = ready();
    let before = f.0.borrow().medium.clone();
    for _ in 0..3000 {
        f.0.borrow_mut().faults.clear();
        f.0.borrow_mut().log.clear();
        for _ in 0..20 {
            let mut a = [0u8; RESP];
            a.iter_mut().for_each(|b| *b = r() as u8);
            a[11] = [0, 0, 0, 4, r() as u8][r() as usize % 5];
            a[10] = [0, 2, 2, r() as u8][r() as usize % 4];
            a[12] = [0x70, 0x71, 0x72, r() as u8][r() as usize % 4];
            f.0.borrow_mut().faults.push_back((a, r() % 2 == 0));
            let lba = r() % 1002;
            let mut b = vec![5u8; (r() % 12) as usize * 512];
            let _ = match r() % 3 {
                0 => d.read_blocks(lba, &mut b),
                1 => d.write(lba, &b),
                _ => d.flush(),
            };
        }
        let s = f.0.borrow();
        assert_eq!((&s.medium[..51200], &s.medium[900 * 512..]), (&before[..51200], &before[900 * 512..]));
    }
}
