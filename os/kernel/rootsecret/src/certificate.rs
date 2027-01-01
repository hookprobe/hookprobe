// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The HTTPS certificate beside the root secret, in the same partition (ADR 0097 D5): two copies of one block each.
//!
//! A certificate is public, so nothing is wiped here. What matters: a power cut while a new one is written leaves the old
//! one, and one damaged copy does no harm. Whether a certificate fits the machine's key is the caller's question.

use crate::{crc32, Disk, BLOCK};

/// Where the two copies begin, in bytes from the start of the partition; well behind the secret.
pub const PLACES: [u64; 2] = [0x1_0000, 0x1_1000];
/// The same for the website's certificate, which has a key of its own (ADR 0097 A1).
pub const WEBSITE: [u64; 2] = [0x1_2000, 0x1_3000];
/// The largest certificate that is kept (DER).
pub const MAX: usize = BLOCK - DATA_AT - 4;

const NAME: [u8; 8] = *b"HEQKCERT";
const VERSION: u32 = 1;
/// The name, the version, the number (it grows with every certificate), the length, the certificate, the checksum of all.
const VERSION_AT: usize = 8;
const NUMBER_AT: usize = 12;
const LENGTH_AT: usize = 16;
const DATA_AT: usize = 20;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Copy_ {
    Good { number: u32, len: usize },
    Newer,
    No,
}

fn word(block: &[u8; BLOCK], at: usize) -> u32 {
    u32::from_le_bytes([block[at], block[at + 1], block[at + 2], block[at + 3]])
}

fn judge(block: &[u8; BLOCK]) -> Copy_ {
    let len = word(block, LENGTH_AT) as usize;
    if block[..VERSION_AT] != NAME || len == 0 || len > MAX || word(block, DATA_AT + len) != crc32(&block[..DATA_AT + len]) {
        return Copy_::No;
    }
    match word(block, VERSION_AT) {
        VERSION => Copy_::Good { number: word(block, NUMBER_AT), len },
        _ => Copy_::Newer,
    }
}

fn look(disk: &mut impl Disk, at: u64, block: &mut [u8; BLOCK]) -> Copy_ {
    if disk.read(at, block) { judge(block) } else { Copy_::No }
}

/// The certificate that was kept last in `places`, or `None`: there is none.
pub fn load<'b>(disk: &mut impl Disk, places: [u64; 2], block: &'b mut [u8; BLOCK]) -> Option<&'b [u8]> {
    let mut best: Option<(u32, u64)> = None;
    for at in places {
        if let Copy_::Good { number, .. } = look(disk, at, block) {
            if best.is_none_or(|(n, _)| number > n) {
                best = Some((number, at));
            }
        }
    }
    // read again: `block` may hold the other copy, and a copy that reads badly now is not used
    match look(disk, best?.1, block) {
        Copy_::Good { len, .. } => block.get(DATA_AT..DATA_AT + len),
        _ => None,
    }
}

/// Keeps `certificate` in the place of the last one in `places`. `false`: the last one is still there, and this one is not kept (it is
/// too long, the disk does not take it, or a newer version wrote there).
pub fn store(disk: &mut impl Disk, places: [u64; 2], certificate: &[u8], block: &mut [u8; BLOCK]) -> bool {
    if certificate.is_empty() || certificate.len() > MAX {
        return false;
    }
    let copies = places.map(|at| look(disk, at, block));
    if copies.contains(&Copy_::Newer) {
        return false;
    }
    let number = copies.map(|c| if let Copy_::Good { number, .. } = c { number } else { 0 });
    let Some(next) = number[0].max(number[1]).checked_add(1) else { return false };
    // the older copy goes first; the last good one is touched only when the new one stands on the disk
    let order = if number[0] <= number[1] { places } else { [places[1], places[0]] };
    write(disk, order[0], next, certificate, block) && {
        let _ = write(disk, order[1], next, certificate, block); // one good copy is enough to start with
        true
    }
}

/// Writes one copy, flushes, and reads it back.
fn write(disk: &mut impl Disk, at: u64, number: u32, certificate: &[u8], block: &mut [u8; BLOCK]) -> bool {
    let end = DATA_AT + certificate.len();
    block.fill(0);
    block[..VERSION_AT].copy_from_slice(&NAME);
    block[VERSION_AT..NUMBER_AT].copy_from_slice(&VERSION.to_le_bytes());
    block[NUMBER_AT..LENGTH_AT].copy_from_slice(&number.to_le_bytes());
    block[LENGTH_AT..DATA_AT].copy_from_slice(&(certificate.len() as u32).to_le_bytes());
    block[DATA_AT..end].copy_from_slice(certificate);
    let sum = crc32(&block[..end]);
    block[end..end + 4].copy_from_slice(&sum.to_le_bytes());
    disk.write(at, block)
        && disk.flush()
        && look(disk, at, block) == Copy_::Good { number, len: certificate.len() }
        && block[DATA_AT..end] == *certificate
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `power`: steps until the power goes. A write that the cut hits keeps its first `torn` bytes.
    struct Fake {
        on: [[u8; BLOCK]; 2],
        late: Option<(usize, [u8; BLOCK])>,
        power: usize,
        torn: usize,
    }
    impl Fake {
        fn new() -> Self {
            Fake { on: [[0; BLOCK]; 2], late: None, power: usize::MAX, torn: 0 }
        }
        fn step(&mut self) -> bool {
            self.power = self.power.saturating_sub(1);
            self.power > 0
        }
        /// The power is back: what was not flushed is there in part.
        fn restart(&mut self) {
            if let Some((i, b)) = self.late.take() {
                self.on[i][..self.torn].copy_from_slice(&b[..self.torn]);
            }
            self.power = usize::MAX;
        }
        fn loaded(&mut self) -> Option<Vec<u8>> {
            load(self, PLACES, &mut [0; BLOCK]).map(<[u8]>::to_vec)
        }
        fn stored(&mut self, c: &[u8]) -> bool {
            store(self, PLACES, c, &mut [0; BLOCK])
        }
    }
    fn place(at: u64) -> usize {
        PLACES.iter().position(|p| *p == at).expect("one of the two places")
    }
    impl Disk for Fake {
        fn read(&mut self, at: u64, block: &mut [u8; BLOCK]) -> bool {
            let i = place(at);
            *block = self.late.filter(|(j, _)| *j == i).map_or(self.on[i], |(_, b)| b);
            self.step()
        }
        fn write(&mut self, at: u64, block: &[u8; BLOCK]) -> bool {
            assert!(self.late.is_none(), "a second write before the first one was flushed");
            self.power > 1 && {
                self.late = Some((place(at), *block));
                self.step()
            }
        }
        fn flush(&mut self) -> bool {
            self.step() && {
                if let Some((i, b)) = self.late.take() {
                    self.on[i] = b;
                }
                true
            }
        }
    }

    const OLD: &[u8] = &[7; 900];
    const NEW: &[u8] = &[9; 1300];

    #[test]
    fn keeps_the_last_one() {
        let mut d = Fake::new();
        assert_eq!(d.loaded(), None);
        for c in [OLD, NEW, OLD, &[1; MAX][..], &[2; 1][..]] {
            assert!(d.stored(c));
            assert_eq!(d.loaded().as_deref(), Some(c));
            assert_eq!(d.on[0], d.on[1]);
        }
        assert!(!d.stored(&[]) && !d.stored(&[1; MAX + 1]));
        assert_eq!(d.loaded().as_deref(), Some(&[2; 1][..]));
    }

    #[test]
    fn a_power_cut_leaves_the_old_or_the_new_one() {
        for before in [None, Some(OLD)] {
            for torn in [0, 1, 8, 20, 512, 1323, 1324, BLOCK] {
                let mut seen = [false; 2];
                for power in 1..14 {
                    let mut d = Fake::new();
                    if let Some(c) = before {
                        assert!(d.stored(c));
                    }
                    (d.power, d.torn) = (power, torn);
                    let said = d.stored(NEW);
                    d.restart();
                    let is = d.loaded();
                    let new = is.as_deref() == Some(NEW);
                    assert!(new || is.as_deref() == before, "{power} {torn}");
                    assert!(new || !said, "said yes and lost it: {power} {torn}");
                    seen[new as usize] = true;
                    // and the place is still good for the next one
                    assert!(d.stored(OLD) && d.loaded().as_deref() == Some(OLD));
                }
                assert!(seen[0] && seen[1]);
            }
        }
    }

    #[test]
    fn one_damaged_copy_does_no_harm() {
        for i in 0..2 {
            for at in (0..DATA_AT).chain([500, DATA_AT + NEW.len() + 3]) {
                let mut d = Fake::new();
                assert!(d.stored(OLD) && d.stored(NEW));
                d.on[i][at] ^= 0x10;
                assert_eq!(d.loaded().as_deref(), Some(NEW));
                d.on[1 - i][at] ^= 0x10;
                assert_eq!(d.loaded(), None);
                assert!(d.stored(OLD) && d.loaded().as_deref() == Some(OLD));
            }
        }
    }

    #[test]
    fn a_newer_version_is_not_overwritten() {
        let mut d = Fake::new();
        assert!(d.stored(NEW));
        let end = DATA_AT + NEW.len();
        d.on[1][VERSION_AT] = 2;
        let sum = crc32(&d.on[1][..end]);
        d.on[1][end..end + 4].copy_from_slice(&sum.to_le_bytes());
        let was = d.on;
        assert!(!d.stored(OLD));
        assert_eq!((d.on, d.loaded().as_deref()), (was, Some(NEW)));
    }

    #[test]
    fn apart_from_the_secret_and_from_each_other() {
        let all = [crate::PLACES, PLACES, WEBSITE].concat();
        assert!(all.windows(2).all(|w| w[1] >= w[0] + BLOCK as u64), "{all:?}");
        assert!(WEBSITE[1] + BLOCK as u64 <= 1 << 20, "outside the partition");
    }

    /// Each has its own two places, and nothing of one reaches the other.
    #[test]
    fn the_website_has_its_own() {
        struct Both([[u8; BLOCK]; 4]);
        fn place(at: u64) -> usize {
            [PLACES, WEBSITE].concat().iter().position(|p| *p == at).expect("one of the four places")
        }
        impl Disk for Both {
            fn read(&mut self, at: u64, block: &mut [u8; BLOCK]) -> bool {
                *block = self.0[place(at)];
                true
            }
            fn write(&mut self, at: u64, block: &[u8; BLOCK]) -> bool {
                self.0[place(at)] = *block;
                true
            }
            fn flush(&mut self) -> bool {
                true
            }
        }
        let (mut d, mut b) = (Both([[0; BLOCK]; 4]), [0; BLOCK]);
        assert!(store(&mut d, PLACES, OLD, &mut b));
        assert_eq!(load(&mut d, WEBSITE, &mut b), None, "Mission Control's certificate for the website");
        assert!(store(&mut d, WEBSITE, NEW, &mut b));
        assert_eq!(load(&mut d, PLACES, &mut b), Some(OLD));
        assert_eq!(load(&mut d, WEBSITE, &mut b), Some(NEW));
    }
}
