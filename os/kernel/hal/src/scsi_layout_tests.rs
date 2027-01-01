// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Laying out a data disk (ADR 0097 A1), and two disks at one controller.
extern crate std;
use super::*;
use crate::gpt::{Layout, MIB, SMALLEST_MIB};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::vec::Vec;

const SMALL: u64 = SMALLEST_MIB * MIB;
type Sectors = BTreeMap<(u16, u64), [u8; 512]>;

/// Units 0 and 1 at target 0, large and almost empty, without a write cache. After `writes` of them the power is gone.
#[derive(Default)]
struct Two {
    sectors: Sectors,
    writes: Option<usize>,
    written: Vec<(u16, u64)>,
    /// Answers every write with yes and keeps another byte.
    lies: bool,
}
struct Bus2(RefCell<Two>);

impl Bus for Bus2 {
    fn run(&self, q: &[u8; REQ], data: Data<'_>) -> Option<[u8; RESP]> {
        let s = &mut *self.0.borrow_mut();
        let (lun, c) = (u16::from(q[3]), &q[19..]);
        let mut a = [0u8; RESP];
        if s.writes == Some(0) {
            return None;
        }
        let at = u64::from(u32::from_be_bytes([c[2], c[3], c[4], c[5]]));
        match (c[0], data) {
            (0xa0, Data::In(b)) => {
                b[..4].copy_from_slice(&16u32.to_be_bytes());
                b[17] = 1;
                a[4..8].copy_from_slice(&(b.len() as u32 - 24).to_le_bytes());
            }
            (0x12, Data::In(b)) => b.fill(0),
            (0x9e, Data::In(b)) => {
                b.fill(0);
                b[..8].copy_from_slice(&(SMALL - 1).to_be_bytes());
                b[10] = 2;
            }
            // the caching page: no cache
            (0x1a, Data::In(b)) => {
                b.fill(0);
                (b[0], b[4], b[5]) = (23, 8, 18);
                a[4..8].copy_from_slice(&(b.len() as u32 - 24).to_le_bytes());
            }
            (0x28, Data::In(b)) => {
                for (to, at) in b.chunks_exact_mut(512).zip(at..) {
                    to.copy_from_slice(s.sectors.get(&(lun, at)).unwrap_or(&[0; 512]));
                }
            }
            (0x2a, Data::Out(b)) => {
                let mut one: [u8; 512] = b.try_into().expect("one sector at a time");
                one[100] ^= u8::from(s.lies);
                s.sectors.insert((lun, at), one);
                s.written.push((lun, at));
                s.writes = s.writes.map(|n| n - 1);
            }
            (other, _) => panic!("{other:#x}"),
        }
        Some(a)
    }
    fn pause(&self, _: u32) {}
}
fn bus(sectors: Sectors, writes: Option<usize>) -> Bus2 {
    Bus2(RefCell::new(Two { sectors, writes, ..Two::default() }))
}
fn unit(b: &Bus2, lun: u16) -> Disk<&Bus2> {
    Disk::find(b, 0, 4096, |d| d.unit().lun == lun).expect("the unit")
}
fn layout(seed: u8) -> Layout {
    Layout::new(SMALL, [seed; 16]).unwrap()
}
fn is_whole(s: &Sectors, l: &Layout) -> bool {
    s.len() == 5 && s.iter().all(|((lun, at), b)| *lun == 1 && *b == l.sector(*at))
}

#[test]
fn an_empty_disk_gets_its_table_and_nothing_else_is_written() {
    let b = bus(Sectors::new(), None);
    let mut d = unit(&b, 1);
    assert_eq!(d.lay_out([3; 16]), Ok(()));
    let l = layout(3);
    assert_eq!(b.0.borrow().written, [SMALL - 33, SMALL - 1, 0, 2, 1].map(|at| (1, at)), "the second table first, the header of the first one last");
    assert!(is_whole(&b.0.borrow().sectors, &l));
    // closed again, and the secret's partition is opened as every other
    for at in [0, 1, 2, MIB, SMALL - 1] {
        assert_eq!(d.write(at, &[1; 512]), Err(BlockErr::WriteRefused));
    }
    let p = gpt::find(&d, &gpt::SECRET).unwrap().unwrap();
    assert!(d.open_writes(&p) && d.write(p.first(), &[1; 512]).is_ok() && d.write(1, &[1; 512]).is_err());
}

/// Cut after each write, and then asked again with another seed: the one that stands on the disk counts.
#[test]
fn after_a_cut_it_is_finished_with_the_seed_on_the_disk() {
    for cut in 1..=5 {
        let b = bus(Sectors::new(), Some(cut));
        let mut d = unit(&b, 1);
        let r = d.lay_out([3; 16]);
        assert!(r.is_err(), "cut after {cut}");
        assert_eq!(d.write(0, &[1; 512]), Err(BlockErr::WriteRefused), "closed after an error too");
        let on_disk = b.0.borrow().sectors.clone();
        assert_eq!(on_disk.len(), cut);
        let b = bus(on_disk, None);
        assert_eq!(unit(&b, 1).lay_out([9; 16]), Ok(()), "after {cut}");
        assert!(is_whole(&b.0.borrow().sectors, &layout(3)), "after {cut}: not the seed of the first try");
    }
}

#[test]
fn a_disk_in_use_is_not_written() {
    for at in [0, 1, 5, MIB, 2 * MIB - 1, SMALL - MIB, SMALL - 1] {
        let b = bus(Sectors::from([((1, at), [7; 512])]), None);
        assert_eq!(unit(&b, 1).lay_out([3; 16]), Err("it is not empty"), "{at}");
        assert!(b.0.borrow().written.is_empty());
    }
}

#[test]
fn a_disk_that_keeps_something_else_is_found_out() {
    let b = bus(Sectors::new(), None);
    b.0.borrow_mut().lies = true;
    let mut d = unit(&b, 1);
    assert_eq!(d.lay_out([3; 16]), Err("the table reads back different"));
    assert_eq!(d.write(1, &[1; 512]), Err(BlockErr::WriteRefused));
}

#[test]
fn two_disks_at_one_controller_do_not_mix() {
    let b = bus(Sectors::new(), None);
    let (mut one, mut two) = (unit(&b, 0), unit(&b, 1));
    assert_eq!(two.lay_out([3; 16]), Ok(()));
    let p = gpt::find(&two, &gpt::SECRET).unwrap().unwrap();
    assert_eq!(gpt::find(&one, &gpt::SECRET), Err("no GPT"));
    assert!(two.open_writes(&p) && two.write(p.first(), &[5; 512]).is_ok());
    assert_eq!(one.write(p.first(), &[6; 512]), Err(BlockErr::WriteRefused), "open at one disk is not open at the other");
    let mut s = [1; 512];
    assert!(one.read_block(p.first(), &mut s).is_ok() && s == [0; 512]);
    assert!(b.0.borrow().written.iter().all(|w| w.0 == 1));
    assert_eq!(Disk::find(&b, 0, 4096, |_| false).err(), Some(NOT_THE_ONE));
}
