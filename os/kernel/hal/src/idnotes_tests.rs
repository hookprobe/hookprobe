// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The notes of the customers: every write may be the last one before the power goes, and nobody gets another one's.
extern crate std;
use super::*;
use boot_abi::kdf::hmac_sha256_2;
use std::collections::BTreeMap;
use std::vec::Vec;

const AT: u64 = 40;
const ANA: Customer = [1; 16];
const BOB: Customer = [2; 16];

#[derive(Clone, Default)]
struct Disk {
    s: BTreeMap<u64, [u8; 512]>,
    writes: usize,
    /// It reads nothing any more.
    dead: bool,
    /// Every write, and `None` for a flush.
    log: Vec<Option<(u64, [u8; 512])>>,
}
impl Disk {
    /// What a disk with a write cache can have kept when the power goes at any moment after `first`: everything before the last
    /// flush, and any part of what came after it. The last write may also be half done.
    fn after_a_cut(&self, first: &Disk) -> Vec<Disk> {
        let mut all = Vec::new();
        for end in 0..=self.log.len() {
            let safe = self.log[..end].iter().rposition(|e| e.is_none()).map_or(0, |k| k + 1);
            let open = end - safe;
            for pick in 0..6 {
                let mut d = Disk { s: first.s.clone(), ..Disk::default() };
                for (k, e) in self.log[..end].iter().enumerate() {
                    let n = k.wrapping_sub(safe);
                    let kept = k < safe || [false, n + 1 == open, n + 1 != open, n % 2 == 0, n % 2 == 1, true][pick];
                    if let (Some((l, b)), true) = (e, kept) {
                        let mut b = *b;
                        if pick == 5 && k + 1 == end {
                            b[30..].fill(0xEE);
                        }
                        d.s.insert(*l, b);
                    }
                }
                all.push(d);
            }
        }
        all
    }
}
impl BlockDev for Disk {
    fn block_count(&self) -> u64 {
        AT + SECTORS
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), BlockErr> {
        assert!((AT..AT + SECTORS).contains(&lba));
        if self.dead {
            return Err(BlockErr::Io);
        }
        *buf = self.s.get(&lba).copied().unwrap_or([0; 512]);
        Ok(())
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), BlockErr> {
        assert!((AT..AT + SECTORS).contains(&lba));
        self.s.insert(lba, *buf);
        self.writes += 1;
        self.log.push(Some((lba, *buf)));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BlockErr> {
        self.log.push(None);
        Ok(())
    }
}

/// Not a real cipher: enough to see that key, name and every byte count.
struct Toy([u8; 32]);
impl Toy {
    fn mix(&self, nonce: &[u8], data: &mut [u8]) {
        for (k, part) in data.chunks_mut(32).enumerate() {
            let s = hmac_sha256_2(&self.0, nonce, &(k as u32).to_le_bytes());
            part.iter_mut().zip(s).for_each(|(b, s)| *b ^= s);
        }
    }
}
impl Seal for Toy {
    fn seal(&self, named: &[u8], copy: &mut [u8; COPY]) -> bool {
        let m = hmac_sha256_2(&self.0, named, &copy[..NOTE]);
        copy[NOTE..NOTE + 32].copy_from_slice(&m);
        self.mix(&m, &mut copy[..NOTE]);
        true
    }
    fn open(&self, named: &[u8], copy: &mut [u8; COPY]) -> bool {
        let m: [u8; 32] = copy[NOTE..NOTE + 32].try_into().unwrap();
        self.mix(&m, &mut copy[..NOTE]);
        hmac_sha256_2(&self.0, named, &copy[..NOTE]) == m
    }
}
const KEY: Toy = Toy([1; 32]);

fn note(x: u8) -> Vec<u8> {
    (0..5000 + x as usize).map(|i| x ^ (i / 7) as u8).collect()
}
/// As after a start.
fn open(d: &Disk) -> Notes {
    let mut n = Notes::new(AT);
    n.look(d).unwrap();
    n
}
fn put(n: &mut Notes, d: &mut Disk, who: &Customer, x: u8) -> Result<(), BlockErr> {
    n.write(d, &KEY, who, &note(x), &mut [0; COPY])
}
fn get_with(d: &Disk, who: &Customer, key: &Toy) -> Result<Vec<u8>, Got> {
    let mut b = [0xAA; COPY];
    match open(d).read(d, key, who, &mut b).unwrap() {
        Got::Note(len) => Ok(b[..len].to_vec()),
        g => {
            assert_eq!(b, [0; COPY], "nothing of it is left in the buffer");
            Err(g)
        }
    }
}
fn get(d: &Disk, who: &Customer) -> Result<Vec<u8>, Got> {
    get_with(d, who, &KEY)
}

#[test]
fn each_customer_has_their_own() {
    let (mut d, mut n) = (Disk::default(), Notes::new(AT));
    assert_eq!((n.look(&d), get(&d, &ANA)), (Ok(0), Err(Got::Nothing)));
    for x in 0..5 {
        put(&mut n, &mut d, &ANA, x).unwrap();
        put(&mut n, &mut d, &BOB, 100 + x).unwrap();
        assert_eq!((get(&d, &ANA), get(&d, &BOB)), (Ok(note(x)), Ok(note(100 + x))));
    }
    assert_eq!(open(&d).customers().copied().collect::<Vec<_>>(), [ANA, BOB]);
    // the shortest and the longest; and what is no note writes nothing
    for len in [1, NOTE] {
        n.write(&mut d, &KEY, &ANA, &std::vec![7; len], &mut [0; COPY]).unwrap();
        assert_eq!(get(&d, &ANA), Ok(std::vec![7; len]));
    }
    let writes = d.writes;
    for (who, len) in [(ANA, 0), (ANA, NOTE + 1), (NOBODY, 9)] {
        assert_eq!(n.write(&mut d, &KEY, &who, &std::vec![7; len], &mut [0; COPY]), Err(BlockErr::OutOfRange));
    }
    assert_eq!(d.writes, writes);
    // gone is gone, also the sealed bytes, and the place is free again
    n.erase(&mut d, &ANA).unwrap();
    assert!((0..32).all(|k| d.s.get(&(AT + k)).is_none_or(|s| *s == [0; 512])));
    assert_eq!((get(&d, &ANA), get(&d, &BOB)), (Err(Got::Nothing), Ok(note(104))));
    put(&mut n, &mut d, &[3; 16], 9).unwrap();
    assert_eq!(open(&d).customers().copied().collect::<Vec<_>>(), [[3; 16], BOB]);
}

#[test]
fn when_all_places_are_taken_nobody_loses_one() {
    let (mut d, mut n) = (Disk::default(), Notes::new(AT));
    let who = |i: usize| -> Customer { core::array::from_fn(|k| if k < 2 { (i + 1).to_le_bytes()[k] } else { 9 }) };
    for i in 0..CUSTOMERS {
        n.write(&mut d, &KEY, &who(i), &[i as u8], &mut [0; COPY]).unwrap();
    }
    let writes = d.writes;
    assert_eq!((put(&mut n, &mut d, &ANA, 1), d.writes), (Err(BlockErr::OutOfRange), writes));
    assert_eq!((open(&d).customers().count(), get(&d, &who(700))), (CUSTOMERS, Ok(std::vec![(700 % 256) as u8])));
    n.erase(&mut d, &who(700)).unwrap();
    put(&mut n, &mut d, &ANA, 1).unwrap();
    assert_eq!((get(&d, &ANA), get(&d, &who(701))), (Ok(note(1)), Ok(std::vec![(701 % 256) as u8])));
}

#[test]
fn a_power_cut_leaves_the_old_note_or_the_new_one() {
    for before in 0..4 {
        let (mut first, mut n) = (Disk::default(), Notes::new(AT));
        put(&mut n, &mut first, &BOB, 200).unwrap();
        (1..=before).for_each(|x| put(&mut n, &mut first, &ANA, x).unwrap());
        first.log.clear();
        let mut whole = first.clone();
        put(&mut n, &mut whole, &ANA, 77).unwrap();
        let all = whole.after_a_cut(&first);
        for (k, d) in all.iter().enumerate() {
            let old = if before == 0 { Err(Got::Nothing) } else { Ok(note(before)) };
            let now = get(d, &ANA);
            assert!(now == old || now == Ok(note(77)), "{before} notes before, state {k}: {:?}", now.map(|n| n.len()));
            assert_eq!(get(d, &BOB), Ok(note(200)));
            // and it goes on from there
            let mut d = d.clone();
            put(&mut open(&d), &mut d, &ANA, 78).unwrap();
            assert_eq!(get(&d, &ANA), Ok(note(78)));
        }
        assert_eq!(get(&whole, &ANA), Ok(note(77)));
        // taking the customer away: the newest note or none, never one from before
        whole.log.clear();
        let mut gone = whole.clone();
        n.erase(&mut gone, &ANA).unwrap();
        for d in gone.after_a_cut(&whole) {
            assert!(matches!(get(&d, &ANA), Err(Got::Nothing)) || get(&d, &ANA) == Ok(note(77)));
        }
    }
}

#[test]
fn a_damaged_note_is_not_replaced_by_the_one_before_it() {
    let (mut d, mut n) = (Disk::default(), Notes::new(AT));
    (1..=3).for_each(|x| put(&mut n, &mut d, &ANA, x).unwrap());
    // note 3 is in copy 0, note 2 in copy 1
    for (sector, byte) in (0..16).map(|k| (k, 9)).chain([40, 47, 48, 64].map(|b| (LAST, b))) {
        let change = |d: &mut Disk, copy| d.s.get_mut(&(n.sector(0, copy) + sector)).unwrap()[byte] ^= 1;
        let mut c = d.clone();
        change(&mut c, 0);
        assert_eq!(get(&c, &ANA), Err(Got::Damaged), "sector {sector}, byte {byte}");
        put(&mut open(&c), &mut c, &ANA, 9).unwrap();
        assert_eq!(get(&c, &ANA), Ok(note(9)), "a new note repairs it");
        let mut c = d.clone();
        change(&mut c, 1);
        // A copy that names somebody else: whose place this is, is not clear. One that says it is newer than note 3: something newer may be lost.
        let unclear = sector == LAST && [40, 47, 48].contains(&byte);
        assert_eq!(get(&c, &ANA), if unclear { Err(Got::Damaged) } else { Ok(note(3)) }, "the copy that does not count, sector {sector}, byte {byte}");
    }
    for k in 0..16 {
        let mut c = d.clone();
        for copy in 0..2 {
            c.s.get_mut(&(n.sector(0, copy) + k)).unwrap()[9] ^= 1;
        }
        assert_eq!(get(&c, &ANA), Err(Got::Damaged));
        put(&mut open(&c), &mut c, &ANA, 9).unwrap();
        assert_eq!(get(&c, &ANA), Ok(note(9)), "a new note repairs it");
    }
}

/// The power goes while a new note takes the place of a damaged one: that something was lost is not forgotten.
#[test]
fn a_power_cut_over_a_damaged_note() {
    for (notes, hurt) in [(1, &[0][..]), (2, &[1]), (3, &[0]), (3, &[0, 1]), (2, &[0, 1])] {
        let (mut first, mut n) = (Disk::default(), Notes::new(AT));
        (1..=notes).for_each(|x| put(&mut n, &mut first, &ANA, x).unwrap());
        for copy in hurt {
            first.s.get_mut(&(n.sector(0, *copy) + 3)).unwrap()[9] ^= 1;
        }
        assert_eq!(get(&first, &ANA), Err(Got::Damaged));
        first.log.clear();
        let mut whole = first.clone();
        put(&mut open(&first), &mut whole, &ANA, 77).unwrap();
        for (k, d) in whole.after_a_cut(&first).iter().enumerate() {
            let now = get(d, &ANA);
            assert!(now == Err(Got::Damaged) || now == Ok(note(77)), "{notes} notes, {hurt:?} damaged, state {k}: {:?}", now.map(|n| n.len()));
        }
        assert_eq!(get(&whole, &ANA), Ok(note(77)));
        // the one after that goes over the damaged one
        put(&mut open(&whole), &mut whole, &ANA, 78).unwrap();
        assert_eq!(get(&whole, &ANA), Ok(note(78)));
    }
}

#[test]
fn a_note_is_worth_nothing_in_another_place_or_under_another_key() {
    let (mut d, mut n) = (Disk::default(), Notes::new(AT));
    put(&mut n, &mut d, &ANA, 1).unwrap();
    assert_eq!(get_with(&d, &ANA, &Toy([2; 32])), Err(Got::Damaged));
    let mut c = d.clone();
    for k in 0..16 {
        let s = c.s.remove(&(n.sector(0, 0) + k)).unwrap();
        c.s.insert(n.sector(5, 0) + k, s);
    }
    assert_eq!(get(&c, &ANA), Err(Got::Damaged));
}

#[test]
fn a_disk_that_does_not_read_is_no_empty_disk() {
    let (mut d, mut n) = (Disk::default(), Notes::new(AT));
    put(&mut n, &mut d, &ANA, 1).unwrap();
    d.dead = true;
    assert_eq!(Notes::new(AT).look(&d), Err(BlockErr::Io));
    assert_eq!(n.read(&d, &KEY, &ANA, &mut [0; COPY]), Err(BlockErr::Io));
    let writes = d.writes;
    assert_eq!((put(&mut n, &mut d, &ANA, 2), d.writes), (Err(BlockErr::Io), writes));
}

#[test]
fn what_the_machine_keeps_for_itself_is_no_customer() {
    let (mut d, mut n) = (Disk::default(), Notes::new(AT));
    put(&mut n, &mut d, &LINE, 5).unwrap();
    put(&mut n, &mut d, &ANA, 6).unwrap();
    let mut n = Notes::new(AT);
    assert_eq!(n.look(&d), Ok(1));
    assert_eq!(n.customers().collect::<Vec<_>>(), [&ANA]);
    assert_eq!((get(&d, &LINE), get(&d, &ANA)), (Ok(note(5)), Ok(note(6))));
}
