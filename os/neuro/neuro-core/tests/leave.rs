// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The note of the devices that are erased, against a plain list, on a disk that loses power at each write.
#![cfg(feature = "graphtab")]
use neuro_core::leave::*;
use neuro_core::splitmix64;
use std::collections::BTreeMap;

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        splitmix64(self.0) % n
    }
}

type Disk = [Option<[u8; SIZE]>; 2];
fn from(d: &Disk) -> Result<Found, Damaged> {
    read([d[0].as_ref(), d[1].as_ref()])
}
/// Writes as the module says. The power goes at the write `cut`, which leaves half of a page; false then.
fn save(d: &mut Disk, n: &Note, cut: Option<u64>) -> bool {
    let (b, first) = (n.write(), from(d).unwrap().first);
    for (i, at) in [first, 1 - first].into_iter().enumerate() {
        let place = &mut d[at];
        if cut == Some(i as u64) {
            let mut torn = place.unwrap_or([0; SIZE]);
            torn[..SIZE / 2].copy_from_slice(&b[..SIZE / 2]);
            *place = Some(torn);
            return false;
        }
        *place = Some(b);
    }
    true
}

#[test]
fn as_a_plain_list_with_the_power_cut_at_each_write() {
    let mut r = Rng(3);
    for _ in 0..40 {
        let (mut disk, mut n): (Disk, _) = ([None; 2], Note::new());
        // who asked: (when, goes)
        let (mut plain, mut open, mut began) = (BTreeMap::<(u16, u32), (u64, bool)>::new(), false, None);
        for now in 1..400u64 {
            let (mut p, mut o, mut b) = (plain.clone(), open, began);
            let wall = (r.below(8) > 0).then_some(now);
            let next = match r.below(8) {
                0 => {
                    if !o {
                        p.values_mut().for_each(|v| v.1 = true);
                        (o, b) = (true, wall);
                    }
                    n.begin(wall)
                }
                1 if o => {
                    p.retain(|_, v| !v.1);
                    o = false;
                    n.done()
                }
                _ => {
                    let who = (1 + r.below(2) as u16, 1 + r.below(40) as u32);
                    p.entry(who).or_insert((wall.unwrap_or(0), false));
                    n.ask(who.0, who.1, wall).unwrap()
                }
            };
            let cut = (r.below(3) == 0).then(|| r.below(2));
            let saved = save(&mut disk, &next, cut);
            // the first write torn: the old note. The second: the new one, which nobody was told of
            if saved || cut == Some(1) {
                (plain, open, began) = (p, o, b);
            }
            let found = from(&disk).unwrap();
            assert_eq!(found.mend, !saved);
            n = found.note;
            if !saved && r.below(2) == 0 {
                assert!(save(&mut disk, &n, None) && from(&disk) == Ok(Found { note: n.clone(), first: 1, mend: false }), "mended, and nothing else has changed");
            }
            assert!(n.all().count() == plain.len() && (n.open(), n.began()) == (open, began));
            assert_eq!(n.since(), plain.values().map(|v| v.0).min());
            for t in 1..3 {
                for d in 0..42 {
                    let is = plain.get(&(t, d));
                    assert_eq!((n.hidden(t, d), n.goes(t, d)), (is.is_some(), is.is_some_and(|v| v.1)));
                }
            }
        }
    }
}

#[test]
fn who_is_done_is_in_no_place() {
    let (mut disk, there): (Disk, _) = ([None; 2], |d: &Disk| d.iter().flatten().any(|b| b.windows(4).any(|w| w == 0x1234_5678u32.to_le_bytes())));
    let n = Note::new().ask(1, 0x1234_5678, Some(5)).unwrap().begin(Some(6)).ask(1, 9, None).unwrap();
    assert!(save(&mut disk, &n, None) && there(&disk));
    let n = n.done();
    // the power goes between the two writes: the other place still has them, and the note says so
    disk[from(&disk).unwrap().first] = Some(n.write());
    assert!(there(&disk));
    let found = from(&disk).unwrap();
    assert!(found.mend && found.note == n && save(&mut disk, &found.note, None) && !there(&disk));
    assert_eq!((n.all().collect::<Vec<_>>(), n.since(), n.goes(1, 9)), (vec![(1, 9)], Some(0), false), "who asked in between waits for the next round, and with no known time counts as late");
}

#[test]
fn full_and_damaged() {
    let mut n = Note::new();
    assert_eq!(n.ask(1, 0, None), None, "device 0 is nobody");
    for d in 1..=ROWS as u32 {
        n = n.ask(1, d, Some(7)).unwrap();
    }
    assert!(n.ask(1, 500, Some(7)).is_none() && n.ask(1, 3, Some(9)).is_some_and(|m| m.since() == Some(7)));
    let good = n.write();
    assert_eq!(read([Some(&good), None]), Ok(Found { note: n.clone(), first: 1, mend: true }));
    assert_eq!(read([None, None]), Ok(Found { note: Note::new(), first: 0, mend: false }));
    // every bit counts, and a damaged note is never "nobody asked"
    for bit in 0..SIZE * 8 {
        let mut bad = good;
        bad[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(read([Some(&bad), Some(&bad)]), Err(Damaged));
        if bit % 97 == 0 {
            assert_eq!(read([Some(&bad), Some(&good)]), Ok(Found { note: n.clone(), first: 0, mend: true }));
            assert_eq!(read([Some(&good), Some(&bad)]), Ok(Found { note: n.clone(), first: 1, mend: true }));
            assert_eq!(read([Some(&bad), None]), Ok(Found { note: Note::new(), first: 0, mend: true }), "the very first write was torn: nobody was promised anything");
        }
    }
    assert_eq!(read([Some(&[0; SIZE]), Some(&[0xff; SIZE])]), Err(Damaged));
}
