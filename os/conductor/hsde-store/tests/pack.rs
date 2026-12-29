// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The packing against the numbers themselves, and against damage.
use hsde_store::pack::{pack, unpack, Error, BLOCK, EXCEPTION, HEAD, MAX_PACKED, ROW};
use hsde_store::probe::{row, Work, WIDTHS};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn back(v: &[u32]) -> Vec<u8> {
    let mut b = vec![0xAA; MAX_PACKED];
    let n = pack(v, &mut b).unwrap();
    b.truncate(n);
    let mut out = [0; BLOCK];
    assert_eq!(unpack(&b, &mut out), Ok((v.len(), n)));
    assert_eq!(&out[..v.len()], v);
    b
}

#[test]
fn every_width_and_every_length_comes_back() {
    let mut r = Rng(7);
    for w in 0..=32u32 {
        let mask = ((1u64 << w) - 1) as u32;
        let v: Vec<u32> = (0..BLOCK).map(|i| if i == 0 { 0 } else if i == 1 { mask } else { r.next() as u32 & mask }).collect();
        for n in [2, 3, 31, 32, 33, 1000, 1023, 1024] {
            back(&v[..n]);
        }
        assert!(back(&v).len() <= HEAD + w as usize * ROW, "a full block of {w} bits takes no more than its words");
    }
    for n in 1..=BLOCK {
        let v: Vec<u32> = (0..n).map(|_| r.next() as u32 >> r.below(32)).collect();
        back(&v);
    }
}

#[test]
fn the_ends_of_the_number_range_come_back() {
    back(&[0]);
    back(&[u32::MAX]);
    back(&[u32::MAX; BLOCK]);
    back(&[0, u32::MAX]);
    let mut v = [u32::MAX - 1; BLOCK];
    v[500] = u32::MAX;
    v[501] = 0;
    back(&v);
}

#[test]
fn a_few_large_numbers_do_not_widen_the_block() {
    let mut v: Vec<u32> = (0..BLOCK as u32).map(|i| i % 16).collect();
    let small = back(&v).len();
    for i in [0, 77, 1023] {
        v[i] = 1 << 30;
    }
    assert_eq!(back(&v).len(), small + 3 * EXCEPTION);
    assert_eq!(back(&[9; BLOCK]).len(), HEAD, "equal numbers take the head only");
}

#[test]
fn the_width_is_the_cheapest_one() {
    let mut r = Rng(99);
    for _ in 0..300 {
        let top = r.below(33) as u32;
        let v: Vec<u32> = (0..1 + r.below(BLOCK as u64)).map(|_| (r.next() as u32).checked_shr(32 - r.below(u64::from(top) + 1) as u32).unwrap_or(0)).collect();
        let base = *v.iter().min().unwrap();
        let cheapest = (0..=32u32).map(|w| w as usize * ROW + v.iter().filter(|x| u64::from(**x - base) >> w != 0).count() * EXCEPTION).min().unwrap();
        assert_eq!(back(&v).len(), HEAD + cheapest);
    }
}

#[test]
fn a_wrong_count_or_too_little_room_is_refused_and_writes_nothing() {
    let mut b = [0x55; MAX_PACKED];
    assert_eq!(pack(&[], &mut b), Err(Error::Count));
    assert_eq!(pack(&[1; BLOCK + 1], &mut b), Err(Error::Count));
    assert_eq!(pack(&vec![1; 70_000], &mut b), Err(Error::Count));
    let v: Vec<u32> = (0..BLOCK as u32).collect();
    let need = back(&v).len();
    assert_eq!(pack(&v, &mut b[..need - 1]), Err(Error::Room));
    assert!(b.iter().all(|x| *x == 0x55));
}

#[test]
fn a_cut_block_is_refused_at_every_length() {
    let mut v: Vec<u32> = (0..BLOCK as u32).map(|i| i % 8).collect();
    v[9] = 1 << 20;
    let b = back(&v);
    let mut out = [0; BLOCK];
    for n in 0..b.len() {
        assert_eq!(unpack(&b[..n], &mut out), Err(Error::Truncated), "{n}");
    }
    let mut more = b.clone();
    more.push(1);
    assert_eq!(unpack(&more, &mut out), Ok((BLOCK, b.len())), "what follows the block is not its own");
}

#[test]
fn a_damaged_head_or_exception_is_refused() {
    let mut v: Vec<u32> = (0..600u32).map(|i| i % 8).collect();
    (v[9], v[12]) = (1 << 20, 1 << 21);
    let good = back(&v);
    let first = good.len() - 2 * EXCEPTION;
    let mut out = [0; BLOCK];
    let mut bad = |at: usize, x: &[u8]| {
        let mut b = good.clone();
        b.resize(MAX_PACKED * 2, 0);
        b[at..at + x.len()].copy_from_slice(x);
        unpack(&b, &mut out)
    };
    assert_eq!(bad(0, &[0, 0]), Err(Error::Count));
    assert_eq!(bad(0, &1025u16.to_le_bytes()), Err(Error::Count));
    assert_eq!(bad(2, &[33]), Err(Error::Head));
    for z in [3, 10, 11] {
        assert_eq!(bad(z, &[1]), Err(Error::Head));
    }
    assert_eq!(bad(8, &601u16.to_le_bytes()), Err(Error::Exception), "more exceptions than numbers");
    assert_eq!(bad(first, &12u16.to_le_bytes()), Err(Error::Exception), "the same place twice");
    assert_eq!(bad(first, &13u16.to_le_bytes()), Err(Error::Exception), "out of order");
    assert_eq!(bad(first + EXCEPTION, &600u16.to_le_bytes()), Err(Error::Exception), "outside the count");
    assert_eq!(bad(first + 2, &7u32.to_le_bytes()), Err(Error::Exception), "one that would have fitted");
    assert!(bad(first, &9u16.to_le_bytes()).is_ok());
}

#[test]
fn no_input_makes_it_panic() {
    let mut r = Rng(3);
    let mut out = [0; BLOCK];
    let good = back(&(0..BLOCK as u32).map(|i| i * i % 5000).collect::<Vec<_>>());
    for _ in 0..200_000 {
        let mut b = good.clone();
        for _ in 0..1 + r.below(3) {
            let within = if r.below(2) == 0 { HEAD } else { b.len() };
            let at = r.below(within as u64) as usize;
            b[at] = r.next() as u8;
        }
        b.truncate(r.below(b.len() as u64 + 1) as usize);
        if let Ok((n, used)) = unpack(&b, &mut out) {
            assert!((1..=BLOCK).contains(&n) && used <= b.len());
        }
    }
}

#[test]
fn the_speed_test_checks_its_own_answers() {
    let mut work = Box::new(Work::new());
    let mut memory = vec![0; 40_000];
    let mut t = 0;
    let mut clock = || { t += 1; t };
    for w in WIDTHS {
        let r = row(w, &mut memory, &mut work, &mut clock).unwrap();
        assert_eq!((r.width, r.wrong), (w, 0));
        assert!(r.numbers >= 10 * BLOCK as u64 && r.pack > 0 && r.interleaved > 0 && r.plain > 0 && r.filter > 0 && r.group > 0);
    }
    assert_eq!(row(3, &mut memory, &mut work, &mut clock), None);
    assert_eq!(row(2, &mut memory[..100], &mut work, &mut clock), None);
}
