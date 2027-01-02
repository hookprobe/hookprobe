// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Gathered writes: for the user the same disk as without them, only with fewer journeys.
extern crate std;
use super::*;
use std::vec;
use std::vec::Vec;

const SECTORS: u64 = 40;

#[derive(Clone, Default)]
struct Disk {
    s: Vec<u8>,
    /// Each write: where, and how many sectors. `None`: a flush.
    log: Vec<Option<(u64, usize)>>,
    /// The sectors in the order they came.
    order: Vec<(u64, u8)>,
    /// So many writes and flushes are good, then none.
    left: Option<usize>,
}
impl Disk {
    fn new() -> Disk {
        Disk { s: vec![0; SECTORS as usize * 512], ..Disk::default() }
    }
    fn goes(&mut self) -> Result<(), BlockErr> {
        if self.left == Some(0) {
            return Err(BlockErr::Io);
        }
        self.left = self.left.map(|n| n - 1);
        Ok(())
    }
}
impl Medium for &mut Disk {
    fn read(&self, lba: u64, out: &mut [u8]) -> Result<(), BlockErr> {
        out.copy_from_slice(&self.s[lba as usize * 512..][..out.len()]);
        Ok(())
    }
    fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), BlockErr> {
        assert!(!data.is_empty() && data.len().is_multiple_of(512));
        self.goes()?;
        self.s[lba as usize * 512..][..data.len()].copy_from_slice(data);
        self.log.push(Some((lba, data.len() / 512)));
        self.order.extend((lba..).zip(data.chunks_exact(512).map(|c| c[7])));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BlockErr> {
        self.goes()?;
        self.log.push(None);
        Ok(())
    }
}

#[test]
fn one_behind_the_other_is_one_journey() {
    let (mut d, mut piece) = (Disk::new(), [0; 8 * 512 + 100]);
    let mut g = Gather::new(&mut d, SECTORS, &mut piece).unwrap();
    for k in 3..23 {
        g.write_block(k, &[k as u8; 512]).unwrap();
    }
    g.write_block(30, &[1; 512]).unwrap();
    g.write_block(30, &[2; 512]).unwrap();
    g.flush().unwrap();
    g.flush().unwrap();
    assert_eq!(d.log, [Some((3, 8)), Some((11, 8)), Some((19, 4)), Some((30, 1)), Some((30, 1)), None, None]);
    assert!((3..23).all(|k| d.s[k * 512..][..512] == [k as u8; 512]) && d.s[30 * 512] == 2);
}

#[test]
fn to_its_user_it_is_the_same_disk() {
    let mut x = 0x1234_5678_9abc_def1u64;
    let mut next = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n
    };
    for room in [1, 2, 5, 64] {
        let (mut d, mut piece) = (Disk::new(), vec![0; room * 512]);
        let (mut want, mut order) = (Disk::new().s, Vec::new());
        let mut g = Gather::new(&mut d, SECTORS, &mut piece).unwrap();
        let mut at = 0;
        for round in 0..20_000u32 {
            match next(8) {
                0 => g.flush().unwrap(),
                1..=3 => {
                    let lba = next(SECTORS);
                    let n = 1 + next(SECTORS - lba) as usize;
                    let mut out = vec![9; n * 512];
                    g.read_blocks(lba, &mut out).unwrap();
                    assert!(out == want[lba as usize * 512..][..n * 512], "round {round}");
                }
                k => {
                    at = if k == 4 { next(SECTORS) } else { (at + 1) % SECTORS };
                    let b = [round as u8; 512];
                    g.write_block(at, &b).unwrap();
                    want[at as usize * 512..][..512].copy_from_slice(&b);
                    order.push((at, round as u8));
                }
            }
        }
        g.flush().unwrap();
        assert!(d.s == want && d.order == order, "not in the order they came, with room for {room}");
    }
}

#[test]
fn a_flush_that_is_good_means_everything_is_there() {
    let plan: Vec<Option<u64>> = [0, 1, 2, 9, 10, 4].map(Some).into_iter().chain([None]).chain([5, 6, 7, 8, 20].map(Some)).chain([None]).collect();
    let mut whole = 0;
    for left in 0..12 {
        let (mut d, mut piece) = (Disk { left: Some(left), ..Disk::new() }, [0; 3 * 512]);
        let mut g = Gather::new(&mut d, SECTORS, &mut piece).unwrap();
        let mut good = 0;
        for (n, step) in plan.iter().enumerate() {
            let done = match step {
                Some(lba) => g.write_block(*lba, &[*lba as u8 + 1; 512]),
                None => g.flush(),
            };
            match done {
                Ok(()) if step.is_none() => good = n,
                Ok(()) => {}
                Err(_) => break, // both stores give up here
            }
        }
        for lba in plan[..good].iter().flatten() {
            assert_eq!(d.s[*lba as usize * 512], *lba as u8 + 1, "left {left}");
        }
        whole += usize::from(good == plan.len() - 1);
    }
    assert!((1..12).contains(&whole));
}

#[test]
fn nothing_outside_the_disk() {
    let (mut d, mut piece) = (Disk::new(), [0; 1024]);
    assert!(Gather::new(&mut d, SECTORS, &mut [0; 511]).is_none());
    let mut g = Gather::new(&mut d, SECTORS, &mut piece).unwrap();
    assert_eq!(g.block_count(), SECTORS);
    assert_eq!(g.write_block(SECTORS, &[1; 512]), Err(BlockErr::OutOfRange));
    assert_eq!(g.read_blocks(SECTORS - 1, &mut [0; 1024]), Err(BlockErr::OutOfRange));
    assert_eq!(g.read_blocks(u64::MAX, &mut [0; 1024]), Err(BlockErr::OutOfRange));
    assert_eq!(g.read_blocks(0, &mut [0; 700]), Err(BlockErr::OutOfRange));
    assert_eq!(g.read_blocks(SECTORS, &mut []), Ok(()));
    g.write_block(SECTORS - 1, &[1; 512]).unwrap();
    g.flush().unwrap();
    assert_eq!(d.log, [Some((SECTORS - 1, 1)), None]);
}
